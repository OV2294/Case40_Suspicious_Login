"""Shared by pipeline and dashboard: timeline, evidence, recommendations, narrative."""
import pandas as pd
LIMITS = ["Data is synthetic, so scores will be lower on real logs",
          "Supervised model needs labelled incidents, and attack sessions are very few",
          "No endpoint or packet data; logs cannot prove intent or who was at the keyboard"]


def timeline(r, auth, app, files):
    a = auth[(auth.user == r.user) & auth.time.between(
        r.time - pd.Timedelta("10min"), r.time)]
    f = files[files.session == r.session]
    return pd.concat([
        a.assign(source="Authentication", detail=a.result +
                 " from " + a.ip + " on " + a.device),
        app[app.session == r.session].assign(
            source="Application", detail=lambda d: "GET " + d.page),
        f.assign(source="File access", detail=f.action + " " + f.file +
                 " [" + f.sensitivity + "] " + f.size_mb.round(1).astype(str) + " MB")
    ])[["time", "source", "detail"]].sort_values("time")


def evidence(r):
    checks = [(r.new_device, "Device is not in the asset register", "Known device used"),
              (r.external_ip, "Login from an external IP",
               "Login from the internal network"),
              (r.off_hours, "Login outside 07:00-20:59",
               "Login during working hours"),
              (r.no_mfa, "MFA not completed", "MFA completed"),
              (r.failed_before >= 2,
               f"{int(r.failed_before)} failed attempts before success", "No repeated failures"),
              (r.sensitive >= 2,
               f"{int(r.sensitive)} sensitive files accessed", "Little sensitive access"),
              (r.download_mb > 20, f"{r.download_mb:.1f} MB downloaded", "Small download volume")]
    return ([a for c, a, b in checks if c],
            [b for c, a, b in checks if not c] + ["A replaced laptop, travel or approved work could explain some signals"])


def recommendations(r):
    out = []
    if r.risk >= 50:
        out += [("P1", "Suspend the session and reset password and tokens"),
                ("P1", "Confirm with the user by phone and preserve all three logs")]
    else:
        out += [("P3", "No urgent action; keep monitoring this user")]
    if r.no_mfa or r.new_device:
        out.append(("P2", "Enforce MFA for new devices and external IPs"))
    if r.download_mb > 20:
        out.append(("P2", "Alert on or block bulk downloads of sensitive files"))
    if r.failed_before >= 2:
        out.append(("P2", "Lock or delay accounts after repeated failed logins"))
    if r.new_device:
        out.append(("P3", "Keep the asset register current"))
    return sorted(out)


# def narrative(r):
#     sup, con = evidence(r)
#     text = (f"# Incident narrative: {r.user} / {r.session}\n\nAt {r.time}, {r.user} logged in from {r.ip} on {r.device}. "
#             f"The session opened {int(r.events)} files ({int(r.sensitive)} sensitive) and downloaded {r.download_mb:.1f} MB. "
#             f"Risk score: {r.risk:.0f}/100. "
#             + ("The pattern is consistent with account misuse, but is not proof.\n" if r.risk >= 50 else "The model does not treat this as an incident.\n"))
#     for title, items in [("Supporting evidence", sup or ["None"]), ("Conflicting evidence", con),
#                          ("Recommendations", [f"{p}: {t}" for p, t in recommendations(r)]), ("Limitations", LIMITS)]:
#         text += f"\n## {title}\n" + "".join(f"- {i}\n" for i in items)
#     return text

def narrative(r):
    sup, con = evidence(r)
    text = (f"# Incident narrative: {r.user} / {r.session}\n\nAt {r.time}, {r.user} logged in from {r.ip} on {r.device}. "
            f"The session opened {int(r.events)} files ({int(r.sensitive)} sensitive) and downloaded {r.download_mb:.1f} MB. "
            f"Risk score: {r.risk:.0f}/100. "
            + ("The pattern is consistent with account misuse, but is not proof.\n" if r.risk >= 50 else "The model does not treat this as an incident.\n"))
    for title, items in [("Supporting evidence", sup or ["None"]), ("Conflicting evidence", con),
                         ("Recommendations", [f"{p}: {t}" for p, t in recommendations(r)])]:
        text += f"\n## {title}\n" + "".join(f"- {i}\n" for i in items)
    return text
