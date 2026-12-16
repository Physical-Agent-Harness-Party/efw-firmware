// SPDX-License-Identifier: BSD-2-Clause
#include <pthread.h>
#include <string.h>
#include <pkcs11.h>
#include "chain.h"

#define SLOT 1
#define SESSIONS 32
#define ROLE_OBJECTS 6
/* Additional TLS certificates follow the six role objects, leaf first in searches. */
static const uint8_t *issuers[7];
static unsigned object_count;
/* Each role has private key, public key, certificate, in that order. */
static const CK_ULONG classes[] = { CKO_PRIVATE_KEY, CKO_PUBLIC_KEY, CKO_CERTIFICATE };
static const char *const labels[] = { "tls", "challenge" };
static struct identity ids[2];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int initialized, present;
static CK_SESSION_HANDLE next_handle;
struct session {
    CK_SESSION_HANDLE handle;
    unsigned matches, signing;
    int searching;
};
static struct session sessions[SESSIONS];

static struct session *lookup(CK_SESSION_HANDLE handle)
{
    for (unsigned i = 0; handle && i < SESSIONS; ++i)
        if (sessions[i].handle == handle)
            return &sessions[i];
    return NULL;
}

/* Enrollment adds certificate and challenge objects. It never supplies the
 * TLS signing fingerprint, which is bound to the public point alone. */
static void load_enrollment(void)
{
    struct identity enrolled;
    size_t size = 0, challenge_size = 0;
    if (!get_identity(EFW_TLS, &enrolled, &size) || !valid_chain(&enrolled, size) ||
        memcmp(ids[0].point, enrolled.point, sizeof(enrolled.point)) ||
        !get_identity(EFW_CHALLENGE, &ids[1], &challenge_size) ||
        !valid_chain(&ids[1], challenge_size) ||
        !memcmp(enrolled.point, ids[1].point, sizeof(enrolled.point)) ||
        !memcmp(enrolled.fingerprint, ids[1].fingerprint, sizeof(enrolled.fingerprint)))
        return;

    size -= offsetof(struct identity, chain);
    memcpy(ids[0].chain, enrolled.chain, size);
    size_t pos = 2 + chain_entry_size(ids[0].chain);
    unsigned count = 0;
    while (pos < size) {
        if (count == sizeof(issuers) / sizeof(issuers[0]))
            return;
        issuers[count++] = ids[0].chain + pos;
        pos += 2 + chain_entry_size(ids[0].chain + pos);
    }
    object_count = ROLE_OBJECTS + count;
}

static CK_RV impl_Initialize(CK_VOID_PTR arg)
{
    CK_C_INITIALIZE_ARGS_PTR a = arg;
    if (initialized)
        return CKR_CRYPTOKI_ALREADY_INITIALIZED;
    if (a && a->reserved)
        return CKR_ARGUMENTS_BAD;
    if (a && (a->CreateMutex || a->DestroyMutex || a->LockMutex || a->UnlockMutex)) {
        if (!a->CreateMutex || !a->DestroyMutex || !a->LockMutex || !a->UnlockMutex)
            return CKR_ARGUMENTS_BAD;
        if (!(a->flags & CKF_OS_LOCKING_OK))
            return CKR_CANT_LOCK;
    }
    size_t size = 0;
    present = get_tls_key(&ids[0], &size) && size == offsetof(struct identity, chain) &&
              ids[0].point[0] == 4;
    if (present) {
        object_count = 2;
        load_enrollment();
    }
    initialized = 1;
    return CKR_OK;
}

static CK_RV impl_Finalize(CK_VOID_PTR reserved)
{
    if (reserved)
        return CKR_ARGUMENTS_BAD;
    memset(sessions, 0, sizeof(sessions));
    memset(ids, 0, sizeof(ids));
    memset(issuers, 0, sizeof(issuers));
    object_count = 0;
    initialized = present = 0;
    return CKR_OK;
}

#define FIELD(dst, str) do { memset(dst, ' ', sizeof(dst)); memcpy(dst, str, sizeof(str)-1); } while (0)
static CK_RV impl_GetInfo(CK_INFO_PTR info)
{
    if (!info)
        return CKR_ARGUMENTS_BAD;
    *info = (CK_INFO){ .cryptokiVersion = {2,40}, .libraryVersion = {1,0} };
    FIELD(info->manufacturerID, "EFW");
    FIELD(info->libraryDescription, "DICE leaf keys");
    return CKR_OK;
}

static CK_RV impl_GetSlotList(CK_BBOOL only_present, CK_SLOT_ID_PTR list, CK_ULONG_PTR n)
{
    if (!n)
        return CKR_ARGUMENTS_BAD;
    CK_ULONG needed = !only_present || present;
    if (list && *n < needed) {
        *n = needed;
        return CKR_BUFFER_TOO_SMALL;
    }
    *n = needed;
    if (list && needed)
        list[0] = SLOT;
    return CKR_OK;
}

static CK_RV impl_GetSlotInfo(CK_SLOT_ID slot, CK_SLOT_INFO_PTR info)
{
    if (slot != SLOT)
        return CKR_SLOT_ID_INVALID;
    if (!info)
        return CKR_ARGUMENTS_BAD;
    *info = (CK_SLOT_INFO){ .flags = present ? CKF_TOKEN_PRESENT : 0 };
    FIELD(info->slotDescription, "EFW DICE");
    FIELD(info->manufacturerID, "EFW");
    return CKR_OK;
}

#define REQUIRE_TOKEN(slot) do { if ((slot) != SLOT) return CKR_SLOT_ID_INVALID; \
    if (!present) return CKR_TOKEN_NOT_PRESENT; } while (0)
static CK_RV impl_GetTokenInfo(CK_SLOT_ID slot, CK_TOKEN_INFO_PTR info)
{
    REQUIRE_TOKEN(slot);
    if (!info)
        return CKR_ARGUMENTS_BAD;
    *info = (CK_TOKEN_INFO){ .flags = CKF_TOKEN_INITIALIZED | CKF_WRITE_PROTECTED,
                             .ulMaxSessionCount = SESSIONS };
    FIELD(info->label, "EFW-DICE");
    FIELD(info->manufacturerID, "EFW");
    FIELD(info->model, "P-256");
    FIELD(info->utcTime, "");
    for (unsigned i = 0; i < 8; ++i) {
        const char hex[] = "0123456789abcdef";
        info->serialNumber[2*i] = hex[ids[0].fingerprint[i] >> 4];
        info->serialNumber[2*i+1] = hex[ids[0].fingerprint[i] & 15];
    }
    for (unsigned i = 0; i < SESSIONS; ++i)
        info->ulSessionCount += sessions[i].handle != 0;
    return CKR_OK;
}

static CK_RV impl_GetMechanismList(CK_SLOT_ID slot, CK_MECHANISM_TYPE_PTR list, CK_ULONG_PTR n)
{
    REQUIRE_TOKEN(slot);
    if (!n)
        return CKR_ARGUMENTS_BAD;
    if (list && !*n) {
        *n = 1;
        return CKR_BUFFER_TOO_SMALL;
    }
    *n = 1;
    if (list)
        *list = CKM_ECDSA;
    return CKR_OK;
}

static CK_RV impl_GetMechanismInfo(CK_SLOT_ID slot, CK_MECHANISM_TYPE mech, CK_MECHANISM_INFO_PTR info)
{
    REQUIRE_TOKEN(slot);
    if (!info)
        return CKR_ARGUMENTS_BAD;
    if (mech != CKM_ECDSA)
        return CKR_MECHANISM_INVALID;
    *info = (CK_MECHANISM_INFO){256, 256, CKF_SIGN | CKF_EC_NAMEDCURVE | CKF_EC_UNCOMPRESS | CKF_EC_F_P};
    return CKR_OK;
}

static CK_RV impl_OpenSession(CK_SLOT_ID slot, CK_FLAGS flags, CK_VOID_PTR app,
                              CK_NOTIFY notify, CK_SESSION_HANDLE_PTR out)
{
    REQUIRE_TOKEN(slot);
    if (!out)
        return CKR_ARGUMENTS_BAD;
    if (!(flags & CKF_SERIAL_SESSION))
        return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
    if (flags & CKF_RW_SESSION)
        return CKR_TOKEN_WRITE_PROTECTED;
    for (unsigned i = 0; i < SESSIONS; ++i) {
        if (!sessions[i].handle) {
            do { ++next_handle; } while (!next_handle || lookup(next_handle));
            sessions[i].handle = *out = next_handle;
            return CKR_OK;
        }
    }
    return CKR_SESSION_COUNT;
}

#define SESSION(h) struct session *s = lookup(h); if (!s) return CKR_SESSION_HANDLE_INVALID
static CK_RV impl_CloseSession(CK_SESSION_HANDLE h)
{
    SESSION(h);
    *s = (struct session){0};
    return CKR_OK;
}

static CK_RV impl_CloseAllSessions(CK_SLOT_ID slot)
{
    REQUIRE_TOKEN(slot);
    memset(sessions, 0, sizeof(sessions));
    return CKR_OK;
}

static CK_RV impl_GetSessionInfo(CK_SESSION_HANDLE h, CK_SESSION_INFO_PTR info)
{
    SESSION(h);
    if (!info)
        return CKR_ARGUMENTS_BAD;
    *info = (CK_SESSION_INFO){SLOT, CKS_RO_PUBLIC_SESSION, CKF_SERIAL_SESSION, 0};
    return CKR_OK;
}

static CK_RV attribute(CK_OBJECT_HANDLE obj, CK_ATTRIBUTE_PTR attr, int match)
{
    int issuer = obj > ROLE_OBJECTS;
    unsigned index = issuer ? 0 : (obj - 1) / 3;
    struct identity *id = &ids[index];
    CK_ULONG cls = issuer ? CKO_CERTIFICATE : classes[(obj - 1) % 3];
    const uint8_t *entry = issuer ? issuers[obj - ROLE_OBJECTS - 1] : id->chain;
    CK_ULONG kind = CKK_EC, cert = CKC_X_509;
    CK_MECHANISM_TYPE mechanism = CKM_ECDSA;
    CK_BBOOL priv = cls == CKO_PRIVATE_KEY, yes = CK_TRUE, no = CK_FALSE;
    uint8_t object_id = issuer ? obj : index + 1;
    static const uint8_t prime256v1[] = {6,8,42,134,72,206,61,3,1,7};
    uint8_t point[67] = {4,65};
    const void *data = NULL;
    size_t n = 0;
#define VALUE(v) do { data = &(v); n = sizeof(v); } while (0)
    switch (attr->type) {
    case CKA_CLASS: VALUE(cls); break;
    case CKA_ID: VALUE(object_id); break;
    case CKA_LABEL: data = labels[index]; n = strlen(data); break;
    case CKA_TOKEN: VALUE(yes); break;
    case CKA_PRIVATE: VALUE(priv); break;
    case CKA_MODIFIABLE: case CKA_COPYABLE: case CKA_DESTROYABLE:
        VALUE(no); break;
    case CKA_VALUE:
        if (priv) {
            attr->ulValueLen = CK_UNAVAILABLE_INFORMATION;
            return CKR_ATTRIBUTE_SENSITIVE;
        }
        if (cls == CKO_CERTIFICATE) {
            data = entry + 2;
            n = chain_entry_size(entry);
        }
        break;
    case CKA_SUBJECT:
        if (cls == CKO_CERTIFICATE)
            data = cert_subject(entry, &n);
        break;
    case CKA_CERTIFICATE_TYPE:
        if (cls == CKO_CERTIFICATE)
            VALUE(cert);
        break;
    default:
        if (cls == CKO_CERTIFICATE)
            break;
        switch (attr->type) {
        case CKA_KEY_TYPE: VALUE(kind); break;
        case CKA_EC_PARAMS: VALUE(prime256v1); break;
        case CKA_EC_POINT:
            if (!priv) {
                memcpy(point + 2, id->point, 65);
                VALUE(point);
            }
            break;
        case CKA_SIGN: case CKA_SENSITIVE: case CKA_ALWAYS_SENSITIVE:
        case CKA_NEVER_EXTRACTABLE: VALUE(priv); break;
        case CKA_ALLOWED_MECHANISMS:
            if (priv)
                VALUE(mechanism);
            break;
        case CKA_ALWAYS_AUTHENTICATE: case CKA_EXTRACTABLE:
        case CKA_ENCRYPT: case CKA_DECRYPT: case CKA_DERIVE: case CKA_VERIFY:
        case CKA_SIGN_RECOVER: case CKA_VERIFY_RECOVER: case CKA_WRAP: case CKA_UNWRAP:
            VALUE(no); break;
        }
    }
#undef VALUE
    if (!data) {
        attr->ulValueLen = CK_UNAVAILABLE_INFORMATION;
        return CKR_ATTRIBUTE_TYPE_INVALID;
    }
    if (match)
        return attr->pValue && n == attr->ulValueLen && !memcmp(data, attr->pValue, n)
            ? CKR_OK : CKR_ATTRIBUTE_VALUE_INVALID;
    if (attr->pValue) {
        if (attr->ulValueLen < n) {
            attr->ulValueLen = CK_UNAVAILABLE_INFORMATION;
            return CKR_BUFFER_TOO_SMALL;
        }
        memcpy(attr->pValue, data, n);
    }
    attr->ulValueLen = n;
    return CKR_OK;
}

static CK_RV impl_GetAttributeValue(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE obj,
                                    CK_ATTRIBUTE_PTR attrs, CK_ULONG count)
{
    SESSION(h);
    if (!obj || obj > object_count)
        return CKR_OBJECT_HANDLE_INVALID;
    if (!attrs && count)
        return CKR_ARGUMENTS_BAD;
    CK_RV rc = CKR_OK;
    for (CK_ULONG i = 0; i < count; ++i) {
        CK_RV result = attribute(obj, &attrs[i], 0);
        if (result != CKR_OK)
            rc = result;
    }
    return rc;
}

static CK_RV impl_FindObjectsInit(CK_SESSION_HANDLE h, CK_ATTRIBUTE_PTR attrs, CK_ULONG count)
{
    SESSION(h);
    if (s->searching)
        return CKR_OPERATION_ACTIVE;
    if (!attrs && count)
        return CKR_ARGUMENTS_BAD;
    s->searching = 1;
    s->matches = 0;
    for (unsigned obj = 1; obj <= object_count; ++obj) {
        CK_ULONG i;
        for (i = 0; i < count; ++i) {
            CK_ATTRIBUTE copy = attrs[i];
            if (attribute(obj, &copy, 1) != CKR_OK)
                break;
        }
        if (i == count)
            s->matches |= 1U << obj;
    }
    return CKR_OK;
}

static CK_RV impl_FindObjects(CK_SESSION_HANDLE h, CK_OBJECT_HANDLE_PTR objs, CK_ULONG max,
                              CK_ULONG_PTR count)
{
    SESSION(h);
    if (!s->searching)
        return CKR_OPERATION_NOT_INITIALIZED;
    if (!count || (!objs && max))
        return CKR_ARGUMENTS_BAD;
    *count = 0;
    for (unsigned obj = 1; obj <= object_count && *count < max; ++obj) {
        if (s->matches & (1U << obj)) {
            objs[(*count)++] = obj;
            s->matches &= ~(1U << obj);
        }
    }
    return CKR_OK;
}

static CK_RV impl_FindObjectsFinal(CK_SESSION_HANDLE h)
{
    SESSION(h);
    if (!s->searching)
        return CKR_OPERATION_NOT_INITIALIZED;
    s->searching = 0;
    return CKR_OK;
}

static CK_RV impl_SignInit(CK_SESSION_HANDLE h, CK_MECHANISM_PTR m, CK_OBJECT_HANDLE key)
{
    SESSION(h);
    if (s->signing)
        return CKR_OPERATION_ACTIVE;
    if (!m)
        return CKR_ARGUMENTS_BAD;
    if (m->mechanism != CKM_ECDSA)
        return CKR_MECHANISM_INVALID;
    if (m->pParameter || m->ulParameterLen)
        return CKR_MECHANISM_PARAM_INVALID;
    if (key > object_count || (key != 1 && key != 4))
        return CKR_KEY_HANDLE_INVALID;
    s->signing = key == 1 ? EFW_TLS : EFW_CHALLENGE;
    return CKR_OK;
}

static CK_RV impl_Sign(CK_SESSION_HANDLE h, CK_BYTE_PTR digest, CK_ULONG len,
                       CK_BYTE_PTR signature, CK_ULONG_PTR size)
{
    SESSION(h);
    unsigned role = s->signing;
    if (!role)
        return CKR_OPERATION_NOT_INITIALIZED;
    s->signing = 0;
    if (!digest || !size)
        return CKR_ARGUMENTS_BAD;
    if (len != 32)
        return CKR_DATA_LEN_RANGE;
    if (!signature || *size < 64) {
        s->signing = role;
        *size = 64;
        return signature ? CKR_BUFFER_TOO_SMALL : CKR_OK;
    }
    uint8_t raw[64];
    int ok = role == EFW_TLS ? sign_tls(ids[0].fingerprint, digest, raw) :
                               sign_digest(role, ids[1].fingerprint, digest, raw);
    if (!ok)
        return CKR_DEVICE_ERROR;
    memcpy(signature, raw, sizeof(raw));
    *size = sizeof(raw);
    return CKR_OK;
}

#include "dispatch.inc"

__attribute__((visibility("default")))
CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR out)
{
    if (!out)
        return CKR_ARGUMENTS_BAD;
    *out = &table;
    return CKR_OK;
}
