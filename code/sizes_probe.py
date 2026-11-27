import csv, oqs

BUDGET_RECORD = 300
NONCRYPTO = 63

rows = []
for name in oqs.get_enabled_sig_mechanisms():
    d = oqs.Signature(name).details
    pk, sg = d["length_public_key"], d["length_signature"]
    rows.append((name, pk, sg, pk + sg, d["claimed_nist_level"]))

rows.sort(key=lambda r: r[3])
budget = BUDGET_RECORD - NONCRYPTO
print(f"crypto budget = {budget} B\n")
print(f"{'scheme':<34}{'pk':>7}{'sig':>8}{'pk+sig':>9}{'lvl':>5}  fits")
for n, pk, sg, tot, lvl in rows[:22]:
    print(f"{n:<34}{pk:>7}{sg:>8}{tot:>9}{lvl:>5}  {'YES' if tot <= budget else ''}")
print("\nsmallest pk+sig overall:", rows[0])
with open("../results/sig_sizes.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["scheme", "pk_bytes", "sig_bytes", "total_bytes", "nist_level"])
    w.writerows(rows)
print(f"\n{len(rows)} mechanisms written")
