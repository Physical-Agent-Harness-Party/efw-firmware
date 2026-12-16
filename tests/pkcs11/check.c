#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <pkcs11.h>
#include "chain.h"
extern unsigned signatures;
extern int mismatched_point;

static void check_key_only(CK_FUNCTION_LIST_PTR f)
{
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE objs[8];
    CK_ULONG count = 0;
    assert(f->C_Initialize(NULL) == CKR_OK);
    assert(f->C_OpenSession(1, CKF_SERIAL_SESSION, NULL, NULL, &session) == CKR_OK);
    assert(f->C_FindObjectsInit(session, NULL, 0) == CKR_OK);
    assert(f->C_FindObjects(session, objs, 8, &count) == CKR_OK && count == 2);
    assert(objs[0] == 1 && objs[1] == 2);
    assert(f->C_FindObjectsFinal(session) == CKR_OK);
    CK_ATTRIBUTE cert = {CKA_VALUE, NULL, 0};
    assert(f->C_GetAttributeValue(session, 3, &cert, 1) == CKR_OBJECT_HANDLE_INVALID);
    assert(f->C_GetAttributeValue(session, 7, &cert, 1) == CKR_OBJECT_HANDLE_INVALID);
    CK_MECHANISM m = {CKM_ECDSA, NULL, 0};
    assert(f->C_SignInit(session, &m, 4) == CKR_KEY_HANDLE_INVALID);
    assert(f->C_SignInit(session, &m, 1) == CKR_OK);
    CK_BYTE sig[64], digest[32] = {0};
    count = sizeof(sig);
    assert(f->C_Sign(session, digest, 32, sig, &count) == CKR_OK && count == sizeof(sig));
    assert(f->C_Finalize(NULL) == CKR_OK);
}

int main(void)
{
    CK_FUNCTION_LIST_PTR f;
    assert(C_GetFunctionList(&f) == CKR_OK);
    assert(f->C_Initialize(NULL) == CKR_OK);
    CK_SESSION_HANDLE a, b;
    assert(f->C_OpenSession(1, CKF_SERIAL_SESSION, NULL, NULL, &a) == CKR_OK);
    assert(f->C_OpenSession(1, CKF_SERIAL_SESSION, NULL, NULL, &b) == CKR_OK);
    CK_OBJECT_HANDLE objs[8];
    CK_ULONG count = 0;
    assert(f->C_FindObjectsInit(a, NULL, 0) == CKR_OK);
    assert(f->C_FindObjects(a, objs, 8, &count) == CKR_OK && count == 7);
    assert(f->C_FindObjectsFinal(a) == CKR_OK);
    CK_BYTE buf[256] = {0}, digest[32] = {0};
    CK_ATTRIBUTE attr = {CKA_VALUE, buf, sizeof(buf)};
    assert(f->C_GetAttributeValue(a, 1, &attr, 1) == CKR_ATTRIBUTE_SENSITIVE);
    assert(attr.ulValueLen == CK_UNAVAILABLE_INFORMATION);
    CK_BBOOL sensitive = 0, extractable = 1;
    CK_ATTRIBUTE flags[] = {
        {CKA_SENSITIVE, &sensitive, sizeof(sensitive)},
        {CKA_EXTRACTABLE, &extractable, sizeof(extractable)}
    };
    assert(f->C_GetAttributeValue(a, 4, flags, 2) == CKR_OK && sensitive && !extractable);
    CK_ATTRIBUTE cert = {CKA_VALUE, NULL, 0};
    assert(f->C_GetAttributeValue(a, 3, &cert, 1) == CKR_OK && cert.ulValueLen > 0);
    struct identity id;
    size_t id_size;
    assert(get_identity(EFW_TLS, &id, &id_size));
    assert(cert.ulValueLen == chain_entry_size(id.chain));
    unsigned char der[EFW_CHAIN_MAX];
    cert.pValue = der;
    assert(f->C_GetAttributeValue(a, 3, &cert, 1) == CKR_OK);
    assert(!memcmp(der, id.chain + 2, cert.ulValueLen));
    const uint8_t *issuer = id.chain + 2 + cert.ulValueLen;
    cert.ulValueLen = sizeof(der);
    assert(f->C_GetAttributeValue(a, 7, &cert, 1) == CKR_OK);
    assert(cert.ulValueLen == chain_entry_size(issuer));
    assert(!memcmp(der, issuer + 2, cert.ulValueLen));
    CK_ATTRIBUTE subject = {CKA_SUBJECT, der, sizeof(der)};
    assert(f->C_GetAttributeValue(a, 7, &subject, 1) == CKR_OK);
    assert(subject.ulValueLen > 2 && der[0] == 0x30);
    assert(f->C_DestroyObject(a, 1) == CKR_FUNCTION_NOT_SUPPORTED);
    CK_MECHANISM m = {CKM_ECDSA, NULL, 0};
    assert(f->C_SignInit(a, &m, 3) == CKR_KEY_HANDLE_INVALID);
    assert(f->C_SignInit(a, &m, 1) == CKR_OK);
    assert(f->C_Sign(b, digest, 32, buf, &count) == CKR_OPERATION_NOT_INITIALIZED);
    assert(f->C_Sign(a, digest, 31, buf, &count) == CKR_DATA_LEN_RANGE);
    assert(f->C_SignInit(a, &m, 1) == CKR_OK);
    assert(f->C_Sign(a, digest, 32, NULL, &count) == CKR_OK && count == 64);
    count = 63;
    assert(f->C_Sign(a, digest, 32, buf, &count) == CKR_BUFFER_TOO_SMALL && count == 64);
    assert(!signatures);
    assert(f->C_Sign(a, digest, 32, buf, &count) == CKR_OK && signatures == 1);
    assert(f->C_SignInit(a, &m, 1) == CKR_OK);
    assert(!rename("tls.key", "saved.key"));
    assert(!rename("challenge.key", "tls.key"));
    assert(f->C_Sign(a, digest, 32, buf, &count) == CKR_DEVICE_ERROR);
    assert(!rename("tls.key", "challenge.key"));
    assert(!rename("saved.key", "tls.key"));
    assert(f->C_CloseSession(a) == CKR_OK);
    assert(f->C_CloseSession(b) == CKR_OK);
    assert(f->C_Finalize(NULL) == CKR_OK);
    assert(!rename("issuer.der", "saved.der"));
    check_key_only(f);
    assert(!rename("saved.der", "issuer.der"));
    mismatched_point = 1;
    check_key_only(f);
    mismatched_point = 0;
    assert(!rename("tls.key", "saved.key"));
    assert(f->C_Initialize(NULL) == CKR_OK);
    assert(f->C_GetSlotList(CK_TRUE, NULL, &count) == CKR_OK && count == 0);
    assert(f->C_OpenSession(1, CKF_SERIAL_SESSION, NULL, NULL, &a) == CKR_TOKEN_NOT_PRESENT);
    assert(f->C_Finalize(NULL) == CKR_OK);
    assert(!rename("saved.key", "tls.key"));
    puts("PASS TLS key-only signing, no certificate or challenge objects after missing or mismatched enrollment");
    puts("PASS session isolation, key attributes, leaf, stale identity, absent token and sign sizing");
}
