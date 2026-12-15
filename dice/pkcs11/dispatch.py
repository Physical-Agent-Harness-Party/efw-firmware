"""Generate typed wrappers for every entry in the pinned Cryptoki header."""
from pathlib import Path
import re
import sys

header = Path(sys.argv[1]).read_text().split("struct CK_FUNCTION_LIST {")[1].split("};")[0]
functions = re.findall(r"CK_RV \(\*C_(\w+)\)\(([^)]*)\);", header)
assert len(functions) == 68
implemented = set(re.findall(r"static CK_RV impl_(\w+)\(", Path(__file__).with_name("module.c").read_text()))
assert implemented <= {name for name, _ in functions}
for name, params in functions:
    if name == "GetFunctionList":
        continue
    args = ", ".join(p.split()[-1] for p in params.split(","))
    call = f"impl_{name}({args})" if name in implemented else "CKR_FUNCTION_NOT_SUPPORTED"
    if name != "Initialize":
        call = f"initialized ? {call} : CKR_CRYPTOKI_NOT_INITIALIZED"
    print(f"""static CK_RV wrap_{name}({params})
{{
    pthread_mutex_lock(&lock);
    CK_RV rc = {call};
    pthread_mutex_unlock(&lock);
    return rc;
}}""")
print("static CK_FUNCTION_LIST table = { .version = {2, 40},")
for name, _ in functions:
    target = "C_GetFunctionList" if name == "GetFunctionList" else "wrap_" + name
    print(f"    .C_{name} = {target},")
print("};")
