import json
import joblib
import pandas as pd
import plotly.express as px
import streamlit as st
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from pipeline import prepare, features, NEEDED
from common import timeline, evidence, recommendations, narrative, LIMITS

st.set_page_config(page_title="Security Incident Console",
                   page_icon="🛡️", layout="wide")
st.markdown("""<style>.block-container{padding-top:2.5rem}
[data-testid="stMetric"]{background:#fff;border:1px solid #d6dde8;border-left:5px solid #2563eb;border-radius:10px;padding:12px}
[data-testid="stSidebar"]{background:#0f2744}
[data-testid="stSidebar"] :is(h1,h2,h3,label,p){color:#e8eef7}
[data-testid="stSidebar"] :is([data-baseweb="select"],[data-baseweb="input"],button,section) :is(p,div,span){color:#0f2744}</style>""", unsafe_allow_html=True)
px.defaults.color_discrete_sequence = ["#2563eb", "#f59e0b", "#10b981"]
COL = {"Alert": "#dc2626", "Normal": "#60a5fa"}


@st.cache_data
def load():
    def read(n): return pd.read_csv(f"output/{n}.csv", parse_dates=["time"])
    return read("sessions_scored"), read("clean_auth"), read("clean_app"), read("clean_files")


st.sidebar.title("🛡️ Control panel")
st.sidebar.subheader("📂 Data source")
source = st.sidebar.radio("Data source", [
                          "Sample data", "Upload my own logs"], label_visibility="collapsed")
if source == "Sample data":
    s, auth, app, files = load()
    quality = json.load(open("output/data_quality.json"))
else:
    ua = st.sidebar.file_uploader("Authentication log (CSV)", type="csv")
    ul = st.sidebar.file_uploader(
        "Application log (.log/.txt)", type=["log", "txt"])
    uf = st.sidebar.file_uploader("File access log (CSV)", type="csv")
    if not (ua and ul and uf):
        st.title("Upload three log files")
        st.write("Authentication columns: " + NEEDED["authentication"])
        st.write("File access columns: " + NEEDED["file access"])
        st.code(
            "2026-11-24 23:47:00 INFO user=user22 session=S00383 GET /records/customer")
        st.stop()
    try:
        s, auth, app, files, quality = prepare(
            ua, ul.getvalue().decode("utf-8", "ignore"), uf)
        s["risk"] = 100 * \
            joblib.load("output/model.joblib").predict_proba(features(s))[:, 1]
    except Exception as e:
        st.error(f"Could not process these files: {e}")
        st.stop()
    st.sidebar.info(
        "Scored by the model trained on the sample data. Treat scores as indicative.")

st.title("Security Incident Console")
st.caption("Case Study 40: Suspicious Login Followed by Data Access. Risk = model's attack probability (0-100).")
st.sidebar.divider()
st.sidebar.subheader("🔎 Filters")
users = st.sidebar.multiselect("Users", sorted(s.user.unique()))
lo, hi = s.time.min().date(), s.time.max().date()
dates = st.sidebar.date_input(
    "Date range", (lo, hi), min_value=lo, max_value=hi)
limit = st.sidebar.slider("Alert threshold", 10, 90, 50)
view = s[s.user.isin(users)] if users else s
if len(dates) == 2:
    view = view[view.time.dt.date.between(*dates)]
if view.empty:
    st.warning("No sessions match these filters.")
    st.stop()
view = view.assign(status=view.risk.ge(
    limit).map({True: "Alert", False: "Normal"}))
alerts = view[view.status == "Alert"].sort_values(
    ["risk", "rule_score", "download_mb"], ascending=False)

k = st.columns(4)
k[0].metric("Sessions analysed", f"{len(view):,}")
k[1].metric("Alerts", len(alerts))
k[2].metric("Users with alerts", alerts.user.nunique())
k[3].metric("Downloaded in alerts", f"{alerts.download_mb.sum()/1024:,.2f} GB")

pool = alerts if len(alerts) else view.sort_values("risk", ascending=False)
labels = {r.session: f"{r.session} | {r.user} | {r.time:%d %b %H:%M} | risk {r.risk:.0f}" for r in pool.itertuples()}
st.sidebar.divider()
st.sidebar.subheader("🧾 Investigate")
sid = st.sidebar.selectbox("Session", list(labels), format_func=labels.get)
r = view[view.session == sid].iloc[0]
tl = timeline(r, auth, app, files)

tabs = st.tabs(["Overview", "Correlation", "Timeline", "Risk indicators",
               "Evidence", "Incident report", "Models and data"])
with tabs[0]:
    st.plotly_chart(px.scatter(view, x="time", y="risk", color="status", color_discrete_map=COL, hover_data=[
                    "user", "session"], title="Session risk over time"))
    a, b = st.columns(2)
    a.plotly_chart(px.bar(alerts.user.value_counts().head(10), title="Alerts by user", labels={
                   "value": "alerts", "index": "user"}).update_layout(showlegend=False))
    b.plotly_chart(px.histogram(alerts, x=alerts.time.dt.hour,
                   nbins=24, title="Alerts by login hour", labels={"x": "hour"}))
    st.dataframe(alerts[["time", "user", "session", "device",
                 "ip", "sensitive", "download_mb", "risk"]], hide_index=True)
with tabs[1]:
    st.subheader(f"Three log sources joined for {r.user}, session {sid}")
    st.write("Authentication events are matched by user within 10 minutes before login; application and file events by session ID.")
    cols = st.columns(3)
    for c, name in zip(cols, ["Authentication", "Application", "File access"]):
        c.metric(f"{name} records", int((tl.source == name).sum()))
    st.dataframe(tl, hide_index=True)
with tabs[2]:
    st.plotly_chart(px.scatter(tl, x="time", y="source", color="source", hover_data=[
                    "detail"], title="Event timeline").update_traces(marker_size=13))
    dl = files[(files.session == sid)].sort_values("time")
    dl = dl.assign(mb=dl.size_mb.where(dl.action == "DOWNLOAD", 0).cumsum())
    st.plotly_chart(px.area(dl, x="time", y="mb",
                    title="Cumulative data downloaded (MB)"))
with tabs[3]:
    names = {"new_device": "New device", "external_ip": "External IP",
             "off_hours": "Off-hours login", "no_mfa": "No MFA"}
    flags = view[list(names)].assign(**{"Repeated failures": view.failed_before >= 2,
                                        "Sensitive access": view.sensitive >= 2, "Large download": view.download_mb > 20}).rename(columns=names)
    rate = flags.groupby(view.status).mean().T * 100
    st.plotly_chart(px.bar(rate, barmode="group", color_discrete_map=COL,
                    title="How often each indicator appears (% of sessions)", labels={"value": "%", "index": ""}))
    st.metric("Selected session: rule score (max 100)", int(r.rule_score))
    st.dataframe(pd.DataFrame({"Indicator": flags.columns, "Present": flags.loc[r.name].astype(
        bool).values}), hide_index=True)
    if source == "Sample data":
        st.image("output/feature_importance.png",
                 caption="Learned from the sample data")
with tabs[4]:
    sup, con = evidence(r)
    a, b = st.columns(2)
    a.subheader("Supporting")
    b.subheader("Conflicting")
    for x in sup:
        a.markdown(f"- **{x}**")
    for x in con:
        b.markdown(f"- {x}")
with tabs[5]:
    st.subheader("Prioritized recommendations")
    st.dataframe(pd.DataFrame(recommendations(r), columns=[
                 "Priority", "Action"]), hide_index=True)
    st.markdown(narrative(r))
    st.download_button("Download incident report",
                       narrative(r), f"incident_{sid}.md")
with tabs[6]:
    if source != "Sample data":
        st.info(
            "Model results below are for the project dataset; uploaded data has no labels.")
    res = pd.read_csv("output/model_results.csv")
    st.subheader("Model results on sample data")
    st.dataframe(res, hide_index=True)
    st.plotly_chart(
        px.bar(res, x="model", y=["precision", "recall", "f1"], barmode="group"))
    st.subheader("Data cleaning (current data)")
    st.dataframe(pd.DataFrame(quality).T)
    # st.subheader("Limitations")
    # for x in LIMITS:
    #     st.markdown(f"- {x}")
