import os
import re
import subprocess
import glob
import time
import struct
import tempfile

LAMA_DIR = os.path.expanduser("~/Documents/YP_VM/Lama")
DRIVER = os.path.join(LAMA_DIR, "_build/default/src/Driver.exe")
RUNTIME_DIR = os.path.join(LAMA_DIR, "runtime")
REGRESSION_DIR = os.path.join(LAMA_DIR, "regression")
PERF_DIR = os.path.join(LAMA_DIR, "performance")
VERIFIER_PATH = "./verifier"

# Ищем собранный интерпретатор со второго дз для сравнения скорости
VM_HW2_PATH = None
for cand in ["./vm", "./vm_hw2"] + sorted(glob.glob("../*2*/vm")):
    if os.path.isfile(cand) and os.access(cand, os.X_OK):
        VM_HW2_PATH = cand
        break

# Driver.exe не умеет компилировать эти тесты, поэтому я исключил их
SKIP_TESTS = {"test054", "test110", "test111"}

test_files = sorted(glob.glob(os.path.join(REGRESSION_DIR, "test*.lama")))
passed, failed, skipped = 0, 0, 0

print(f"=== Running regression tests ({len(test_files)} files) ===\n")

def clean_output(text):
    return " ".join(text.replace(">", "").split())

for test in test_files:
    base = os.path.splitext(test)[0]
    tname = os.path.basename(base)

    if tname in SKIP_TESTS:
        print(f"[{tname}] SKIPPED (not supported by Driver.exe)")
        skipped += 1
        continue

    bc_file = tname + ".bc"
    input_file = base + ".input" if os.path.exists(base + ".input") else None

    res_b = subprocess.run([DRIVER, "-I", RUNTIME_DIR, "-b", test], capture_output=True, text=True)
    if res_b.returncode != 0:
        print(f"[{tname}] FAILED TO COMPILE .bc\n{res_b.stderr}")
        failed += 1
        continue

    # Если есть отдельный .input файл - беру его, иначе пихаю в stdin нули
    stdin_data = "0\n" * 16
    if input_file:
        with open(input_file, "r") as f:
            stdin_data = f.read()

    ref_run = subprocess.run([DRIVER, "-I", RUNTIME_DIR, "-s", test], input=stdin_data, capture_output=True, text=True, timeout=15)
    expected = ref_run.stdout

    vm_run = subprocess.run([VERIFIER_PATH, bc_file], input=stdin_data, capture_output=True, text=True, timeout=15)
    actual = vm_run.stdout

    # Сверка. Учитываем, что тест может проверять легальную runtime-ошибку (как test803)
    if ref_run.returncode != 0:
        is_ok = (vm_run.returncode > 0)
    else:
        is_ok = (vm_run.returncode == 0) and (clean_output(actual) == clean_output(expected))

    if is_ok:
        passed += 1
        if ref_run.returncode != 0:
            print(f"[{tname}] OK (expected runtime error caught: {vm_run.stderr.strip()})")
        else:
            print(f"[{tname}] OK")
    else:
        failed += 1
        print(f"[{tname}] FAILED (Exit Code: {vm_run.returncode}, Ref Exit Code: {ref_run.returncode})")
        if vm_run.stderr.strip():
            print(f"  --- VM STDERR ---\n{vm_run.stderr.strip()}")
        print(f"  --- EXPECTED ---\n{expected.strip()}")
        print(f"  --- ACTUAL ---\n{actual.strip()}")
        print("-" * 50)

    if os.path.exists(bc_file):
        os.remove(bc_file)

print(f"\n==========================================")
print(f"SUMMARY: Passed: {passed}, Failed: {failed}, Skipped: {skipped}")


print(f"\n=== Testing corrupted input files diagnostics ===\n")

# Собираем минимальный .bc с одной функцией main для тестов верификатора
def build_bc(strings, code_bytes, globals_cnt=0, main_offset=0):
    str_table = b"\x00".join(s.encode("ascii") for s in strings) + b"\x00"
    pub_table = struct.pack("<iiB", 0, main_offset, 0)
    header = struct.pack("<iii", len(str_table), globals_cnt, 1)
    return header + pub_table + str_table + code_bytes

code_underflow = (
    b"\x52" + struct.pack("<ii", 2, 0) +  # BEGIN 2 0
    b"\x01" +                             # BINOP + (на пустом стеке)
    b"\x16"                               # END
)

code_merge_mismatch = (
    b"\x52" + struct.pack("<ii", 2, 0) +  # 0x00: BEGIN 2 0
    b"\x10" + struct.pack("<i", 1) +      # 0x09: CONST 1
    b"\x50" + struct.pack("<i", 0x18) +   # 0x0e: CJMPz 0x18 (глубина 0)
    b"\x10" + struct.pack("<i", 42) +     # 0x13: CONST 42 (глубина 1)
    b"\x10" + struct.pack("<i", 0) +      # 0x18: CONST 0 (слияние 0 vs 1)
    b"\x16"                               # 0x1d: END
)

code_bad_local = (
    b"\x52" + struct.pack("<ii", 2, 1) +  # BEGIN 2 1
    b"\x21" + struct.pack("<i", 5) +      # LD L(5)
    b"\x16"                               # END
)

code_mid_jump = (
    b"\x52" + struct.pack("<ii", 2, 0) +  # BEGIN 2 0
    b"\x15" + struct.pack("<i", 2)        # JMP внутрь BEGIN
)

code_arity_mismatch = (
    b"\x52" + struct.pack("<ii", 2, 0) +       # 0x00: BEGIN 2 0
    b"\x56" + struct.pack("<ii", 0x13, 1) +    # 0x09: CALL 0x13 1
    b"\x16" +                                  # 0x12: END
    b"\x52" + struct.pack("<ii", 3, 0) +       # 0x13: BEGIN 3 0
    b"\x10" + struct.pack("<i", 0) +           # 0x1c: CONST 0
    b"\x16"                                    # 0x21: END
)

bad_cases = [
    ("File too short (< 12 bytes)", b"\x01\x02\x03"),
    ("Negative header fields", struct.pack("<iii", -5, 0, 0)),
    ("Tables size exceeds file size", struct.pack("<iii", 1000, 0, 10)),
    ("Non-null-terminated string table", struct.pack("<iii", 3, 0, 0) + b"abc\xff"),
    ("Missing 'main' public symbol", struct.pack("<iii", 5, 0, 0) + b"test\x00\xff"),
    ("Invalid opcode 0xFE", build_bc(["main"], b"\x52" + struct.pack("<ii", 2, 0) + b"\xfe\xff")),
    ("Truncated CONST instruction", build_bc(["main"], b"\x52" + struct.pack("<ii", 2, 0) + b"\x10\x01")),
    ("Jump target out of bounds", build_bc(["main"], b"\x52" + struct.pack("<ii", 2, 0) + b"\x15" + struct.pack("<i", 9999))),
    ("Operand stack underflow", build_bc(["main"], code_underflow)),
    ("Stack depth mismatch on merge", build_bc(["main"], code_merge_mismatch)),
    ("Local variable index out of bounds", build_bc(["main"], code_bad_local)),
    ("Jump into the middle of instruction", build_bc(["main"], code_mid_jump)),
    ("CALL argument count mismatch", build_bc(["main"], code_arity_mismatch)),
]

for desc, payload in bad_cases:
    with tempfile.NamedTemporaryFile(suffix=".bc", delete=False) as tf:
        tf.write(payload)
        tf_name = tf.name
    res = subprocess.run([VERIFIER_PATH, tf_name], capture_output=True, text=True)
    os.remove(tf_name)

    # Должен упасть с ненулевым кодом и отдать диагностику
    status = "OK" if res.returncode != 0 and "VM Error:" in res.stderr else "FAILED"
    print(f"[{status}] {desc}: {res.stderr.strip()}")


perf_files = sorted(glob.glob(os.path.join(PERF_DIR, "*.lama")))
if perf_files:
    print(f"\n=== Performance comparison ({len(perf_files)} tests) ===\n")
    hw2_col = "HW2 VM (s)" if VM_HW2_PATH else "HW2 (N/A)"
    print(f"{'Test':<12} | {'Verify (ms)':<12} | {'My VM (s)':<12} | {hw2_col:<12} | {'lamac -s (s)':<13} | {'lamac -i (s)':<13}")
    print("-" * 88)

    for ptest in perf_files:
        base = os.path.splitext(ptest)[0]
        tname = os.path.basename(base)
        bc_file = tname + ".bc"

        res_b = subprocess.run([DRIVER, "-I", RUNTIME_DIR, "-b", ptest], capture_output=True, text=True)
        if res_b.returncode != 0:
            continue

        hw4_run = subprocess.run([VERIFIER_PATH, "--bench", bc_file], input="", capture_output=True, text=True)
        m = re.search(r"verify:\s*([\d.]+)\s*ms,\s*exec:\s*([\d.]+)\s*ms", hw4_run.stderr)
        if m:
            verify_ms = float(m.group(1))
            exec_s = float(m.group(2)) / 1000.0
        else:
            verify_ms, exec_s = -1.0, -1.0

        if VM_HW2_PATH:
            t0 = time.perf_counter()
            subprocess.run([VM_HW2_PATH, bc_file], input="", capture_output=True, text=True)
            t_hw2 = time.perf_counter() - t0
            hw2_str = f"{t_hw2:<12.4f}"
        else:
            hw2_str = f"{'N/A':<12}"

        t0 = time.perf_counter()
        subprocess.run([DRIVER, "-I", RUNTIME_DIR, "-s", ptest], input="", capture_output=True, text=True)
        t_ref_s = time.perf_counter() - t0

        t0 = time.perf_counter()
        subprocess.run([DRIVER, "-I", RUNTIME_DIR, "-i", ptest], input="", capture_output=True, text=True)
        t_ref_i = time.perf_counter() - t0

        print(f"{tname:<12} | {verify_ms:<12.4f} | {exec_s:<12.4f} | {hw2_str} | {t_ref_s:<13.4f} | {t_ref_i:<13.4f}")

        if os.path.exists(bc_file):
            os.remove(bc_file)