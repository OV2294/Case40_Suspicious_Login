"""Synthetic NOISY logs: authentication, application (raw text), file access."""
from collections import Counter
import random
import pandas as pd
from datetime import datetime, timedelta
random.seed(40)
USERS = [f"user{i:02d}" for i in range(1, 26)]
auth, app, files, truth = [], [], [], []


def stamp(t):  # mixed timestamp formats (noise)
    return t.strftime(random.choice(["%Y-%m-%d %H:%M:%S"]*8 + ["%d/%m/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S"]))


def messy(u):
    return random.choice([u]*9 + [u.upper(), f" {u} "])


def session(sid, user, start, kind):
    new = kind in ("attack", "new_laptop", "stealth", "travel")
    device = f"NEW-{random.randint(1000, 9999)}" if new else f"LAP-{user[-2:]}"
    ip = f"185.{random.randint(10, 250)}.{random.randint(1, 250)}.7" if kind in (
        "attack", "stealth", "travel") else f"10.0.{int(user[-2:])}.{random.randint(2, 20)}"
    fails = random.randint(1, 5) if kind == "attack" else (
        random.random() < .08) * 1
    t = start
    for _ in range(fails):
        auth.append([stamp(t), messy(user), ip, device, "FAIL", "NO", ""])
        t += timedelta(seconds=20)
    auth.append([stamp(t), messy(user), ip, device, "SUCCESS",
                "YES" if kind != "attack" else "NO", sid])
    n, sens_p, dl_p, size = {
        "attack": (random.randint(10, 22), .8, .7, 40), "stealth": (6, .35, .35, 6),
        "bulk_job": (random.randint(14, 22), .1, .7, 25), "new_laptop": (7, .15, .2, 3),
        "normal": (random.randint(3, 10), .08, .15, 2),
        "insider": (random.randint(7, 16), .45, .5, 12), "travel": (random.randint(6, 16), .4, .45, 12)}[kind]
    for _ in range(n):
        t += timedelta(seconds=random.randint(15, 200))
        sens = random.random() < sens_p
        page = "/records/customer" if sens else random.choice(
            ["/home", "/reports", "/tickets"])
        app.append(
            f"{stamp(t)} INFO user={messy(user).strip()} session={sid} GET {page}")
        act = "DOWNLOAD" if random.random() < dl_p else "VIEW"
        mb = round(random.uniform(.2, 2) *
                   (size if act == "DOWNLOAD" else .2), 2)
        files.append([stamp(t + timedelta(seconds=3)), messy(user), sid,
                      f"{'payroll' if sens else 'doc'}_{random.randint(1, 300)}.xlsx",
                      "HIGH" if sens else "LOW", act, mb])
    truth.append([sid, int(kind in ("attack", "stealth", "insider"))])


kinds = ["normal"]*1100 + ["attack"]*24 + ["stealth"]*8 + \
    ["bulk_job"]*20 + ["new_laptop"]*30 + ["insider"]*14 + ["travel"]*14
random.shuffle(kinds)
for i, k in enumerate(kinds):
    day = datetime(2026, 11, 1) + timedelta(days=random.randint(0, 29))
    hour = random.choice([0, 1, 2, 3, 14, 23]) if k == "attack" or (k in (
        "insider", "travel") and random.random() < .5) else max(0, min(23, int(random.gauss(13, 3.5))))
    session(f"S{i:05d}", random.choice(USERS), day.replace(
        hour=hour, minute=random.randint(0, 59)), k)

for rows in (auth, files):  # duplicates and missing values
    rows += random.sample(rows, len(rows)//40)
for r in random.sample(auth, len(auth)//40):
    r[2] = None
for r in random.sample(files, len(files)//50):
    r[6] = None
for r in random.sample(files, 25):
    r[6] = -1
app += random.sample(app, 150) + ["### corrupted line ###"]*60
random.shuffle(app)

pd.DataFrame(auth, columns="time user ip device result mfa session".split()).to_csv(
    "data/auth_log.csv", index=False)
pd.DataFrame(files, columns="time user session file sensitivity action size_mb".split(
)).to_csv("data/file_access_log.csv", index=False)
open("data/application.log", "w").write("\n".join(app))
pd.DataFrame(truth, columns=["session", "label"]).to_csv(
    "data/ground_truth.csv", index=False)

# ---- Console summary --------------------------------------------------------
line = "=" * 62
print(line + "\n SYNTHETIC LOG GENERATOR - Case Study 40\n" + line)
print(f"Sessions generated : {len(kinds)}  (users: {len(USERS)})")
print("\nSession types (M = malicious, B = benign):")
for k, n in Counter(kinds).most_common():
    print(
        f"  {k:<11}{n:>5}   {'M' if k in ('attack', 'stealth', 'insider') else 'B'}")
bad = sum(label for _, label in truth)
print(
    f"\nMalicious sessions : {bad} of {len(truth)} ({100 * bad / len(truth):.1f}%)")
print("\nFiles written to data/ (noise already injected):")
for name, n in [("auth_log.csv", len(auth)), ("file_access_log.csv", len(files)),
                ("application.log", len(app)), ("ground_truth.csv", len(truth))]:
    print(f"  {name:<22}{n:>6} rows")
print("Noise added: duplicates, missing IP/size, negative sizes, mixed time formats,")
print("             untidy usernames and corrupted log lines.")
