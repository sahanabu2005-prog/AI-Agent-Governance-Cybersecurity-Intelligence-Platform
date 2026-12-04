"""
AI Agent Governance, Cybersecurity Intelligence and Advanced Data Analytics Platform
Streamlit Dashboard — app/dashboard.py

Run from workspace root:
    streamlit run app/dashboard.py
"""

import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go

# ---------------------------------------------------------------------------
# Page config
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="AI Governance & Cybersecurity Analytics",
    page_icon="🛡️",
    layout="wide",
)

# ---------------------------------------------------------------------------
# Sidebar navigation
# ---------------------------------------------------------------------------
page = st.sidebar.radio(
    "Navigate",
    [
        "🏠 Overview",
        "🔍 EDA Explorer",
        "📊 Statistical Profiling",
        "🎯 Risk Scoring",
        "🛡️ Threat Intelligence",
        "🔮 Future Risk Projection",
    ],
)

# ---------------------------------------------------------------------------
# Data loaders (all cached)
# ---------------------------------------------------------------------------

@st.cache_data
def load_clean_dataset():
    df = pd.read_parquet("data/processed/clean_dataset.parquet")
    df["Label"] = df["Label"].astype(str)
    return df


@st.cache_data
def load_features_engineered():
    df = pd.read_parquet("data/processed/features_engineered.parquet")
    df["Label"] = df["Label"].astype(str)
    return df


@st.cache_data
def load_scored_dataset():
    df = pd.read_parquet("data/processed/scored_dataset.parquet")
    df["Label"] = df["Label"].astype(str)
    return df


@st.cache_data
def load_statistical_profile():
    return pd.read_csv("reports/phase2_statistical_profile.csv")


@st.cache_data
def load_threat_summary():
    return pd.read_csv("reports/threat_intelligence/threat_summary.csv")


@st.cache_data
def load_port_vulnerability_index():
    return pd.read_csv("data/processed/port_vulnerability_index.csv")


@st.cache_data
def load_soc_report():
    with open("reports/threat_intelligence/soc_report.md", "r", encoding="utf-8") as f:
        return f.read()


@st.cache_data
def load_analytics_charter():
    with open("reports/phase5_analytics_charter.md", "r", encoding="utf-8") as f:
        return f.read()


@st.cache_data
def load_anomalous_benign_flows():
    return pd.read_csv("reports/phase5_anomalous_benign_flows.csv")


# ===========================================================================
# PAGE 1 — Overview
# ===========================================================================
if page == "🏠 Overview":
    st.title("AI Agent Governance & Cybersecurity Intelligence Platform")
    st.subheader("CICIDS2017 PortScan Dataset Analytics")
    st.caption(
        "This platform analyses network flow records captured during a real PortScan attack session. "
        "Every insight is derived from statistics — no machine learning model is used."
    )

    df = load_clean_dataset()

    # Normalise label for counting
    total_flows = len(df)
    portscan_count = int((df["Label"] == "PortScan").sum())
    benign_count = int((df["Label"] == "BENIGN").sum())
    attack_rate = portscan_count / total_flows * 100 if total_flows > 0 else 0.0
    unique_ports = (
        int(df["Destination Port"].nunique())
        if "Destination Port" in df.columns
        else 0
    )

    # KPI metric cards
    st.markdown(
        "**📌 At a Glance** — Four headline numbers that describe the dataset. "
        "A high attack rate means roughly half of all recorded flows were part of a PortScan attack."
    )
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Flows", f"{total_flows:,}")
    col2.metric("PortScan Attacks", f"{portscan_count:,}")
    col3.metric("Attack Rate", f"{attack_rate:.1f}%")
    col4.metric("Unique Ports", f"{unique_ports:,}")
    st.caption(
        f"🔍 Out of **{total_flows:,}** recorded network flows, **{portscan_count:,}** ({attack_rate:.1f}%) "
        f"were PortScan attacks targeting **{unique_ports:,}** different destination ports. "
        "This confirms an active, wide-ranging scan of the network."
    )

    st.markdown("---")

    # Class distribution bar chart
    st.subheader("Class Distribution")
    st.caption(
        "📊 **What this chart shows:** Each bar represents one class of network traffic. "
        "A balanced split (equal BENIGN and PortScan) means the dataset is well-suited for "
        "statistical comparison — neither class overwhelms the analysis."
    )
    fig = px.bar(
        x=["BENIGN", "PortScan"],
        y=[benign_count, portscan_count],
        labels={"x": "Traffic Class", "y": "Flow Count"},
        color=["BENIGN", "PortScan"],
        color_discrete_map={"BENIGN": "#3b82f6", "PortScan": "#ef4444"},
        title="BENIGN vs PortScan Flow Counts",
    )
    fig.update_layout(showlegend=False)
    st.plotly_chart(fig, use_container_width=True)
    st.caption(
        f"✅ The dataset contains **{benign_count:,} BENIGN** flows (normal traffic) and "
        f"**{portscan_count:,} PortScan** flows (attack traffic). The near-equal split ensures "
        "statistical comparisons between classes are reliable and unbiased."
    )
    st.success(
        f"**📋 Result:** The dataset is **perfectly balanced** — {benign_count:,} normal flows and "
        f"{portscan_count:,} attack flows. This means the statistical analysis is not skewed by one "
        f"class dominating the other. With a {attack_rate:.0f}% attack rate, this network was under "
        "active, sustained attack during the capture period — almost every second flow was malicious."
    )

    st.markdown("---")
    st.subheader("About This Platform")
    st.markdown(
        """
        This platform delivers a fully transparent, statistics-driven analytics suite for the
        **CICIDS2017 PortScan dataset** — a balanced sample of 10,000 network flow records
        (5,000 BENIGN + 5,000 PortScan attacks).

        **Pipeline phases:**
        | Phase | Description |
        |---|---|
        | 1 | Data Ingestion & Quality Audit |
        | 2 | Exploratory Data Analysis & Statistical Profiling |
        | 3 | Preprocessing & Derived Feature Engineering |
        | 4 | Pattern-Based Risk Scoring Engine |
        | 5 | Advanced Statistical Insights & Anomaly Profiling |
        | 6 | Threat Intelligence Reporting Engine |
        | 7 | This dashboard |

        No machine learning model is trained. Every score and insight is derived from
        statistical rules grounded in the Phase 2 inter-class analysis — making every
        output fully auditable and explainable.
        """
    )


# ===========================================================================
# PAGE 2 — EDA Explorer
# ===========================================================================
elif page == "🔍 EDA Explorer":
    st.title("EDA Explorer")
    st.caption(
        "Explore how any network flow feature differs between normal (BENIGN) and attack (PortScan) traffic. "
        "Use the selector below to pick a feature, then read the analysis beneath each chart."
    )

    df = load_features_engineered()

    numeric_cols = [
        c for c in df.select_dtypes(include=[np.number]).columns if c != "Label_Encoded"
    ]

    st.markdown(
        "💡 **How to use this page:** Select any feature from the dropdown. "
        "The histogram shows how often each value appears for BENIGN (blue) vs PortScan (red) flows. "
        "The box plot summarises the spread. A large gap between the two classes means the feature is a strong attack signal."
    )

    # Controls
    selected_feature = st.selectbox("Select a feature", options=numeric_cols)
    label_filter = st.radio("Show", ["All", "BENIGN only", "PortScan only"], horizontal=True)

    if label_filter == "BENIGN only":
        plot_df = df[df["Label"] == "BENIGN"]
    elif label_filter == "PortScan only":
        plot_df = df[df["Label"] == "PortScan"]
    else:
        plot_df = df

    # -----------------------------------------------------------------------
    # Pre-compute all class-level statistics once — used by charts AND table
    # -----------------------------------------------------------------------
    b_vals = df[df["Label"] == "BENIGN"][selected_feature].dropna()
    p_vals = df[df["Label"] == "PortScan"][selected_feature].dropna()

    b_mean   = b_vals.mean()
    b_median = b_vals.median()
    b_std    = b_vals.std()
    b_min    = b_vals.min()
    b_max    = b_vals.max()
    b_q1     = b_vals.quantile(0.25)
    b_q3     = b_vals.quantile(0.75)
    b_iqr    = b_q3 - b_q1

    p_mean   = p_vals.mean()
    p_median = p_vals.median()
    p_std    = p_vals.std()
    p_min    = p_vals.min()
    p_max    = p_vals.max()
    p_q1     = p_vals.quantile(0.25)
    p_q3     = p_vals.quantile(0.75)
    p_iqr    = p_q3 - p_q1

    # -----------------------------------------------------------------------
    # Separation Score 0–100 using normalised median distance (Cohen's d proxy)
    # Capped at 100 so it always stays in a meaningful 0–100 range.
    # Formula: sep_score = min(100, (|median_B - median_P| / pooled_std) * 50)
    # where pooled_std = sqrt((std_B^2 + std_P^2) / 2)
    # A score of 100 = perfectly separated; 0 = completely identical distributions.
    # -----------------------------------------------------------------------
    pooled_std = ((b_std ** 2 + p_std ** 2) / 2) ** 0.5 + 1e-9
    cohens_d   = abs(b_median - p_median) / pooled_std
    sep_score  = min(100, round(cohens_d * 50, 1))   # 50 → score 100 when d=2 (very large effect)

    # Separation tier
    if sep_score >= 80:
        sep_label = "Excellent (very strong attack signal)"
        sep_color = "success"
    elif sep_score >= 55:
        sep_label = "Good (reliable attack signal)"
        sep_color = "success"
    elif sep_score >= 30:
        sep_label = "Moderate (partial signal — combine with others)"
        sep_color = "info"
    else:
        sep_label = "Weak (poor class separator)"
        sep_color = "warning"

    # Direction: is PortScan higher or lower than BENIGN?
    direction_word = "lower" if p_median < b_median else "higher"
    direction_icon = "⬇️" if p_median < b_median else "⬆️"

    col_hist, col_box = st.columns(2)

    with col_hist:
        fig_hist = px.histogram(
            plot_df,
            x=selected_feature,
            color="Label",
            barmode="overlay",
            opacity=0.6,
            color_discrete_map={"BENIGN": "#3b82f6", "PortScan": "#ef4444"},
            title=f"Histogram — {selected_feature}",
        )
        st.plotly_chart(fig_hist, use_container_width=True)
        st.caption(
            f"📊 **Histogram:** Each bar = number of flows with values in that range. "
            f"Blue = BENIGN (normal), Red = PortScan (attack). "
            f"Well-separated colour groups mean this feature reliably flags attacks. "
            f"Heavily overlapping bars mean both classes look similar on this feature."
        )
        # Histogram result — based on value-range overlap
        value_overlap = min(b_max, p_max) - max(b_min, p_min)
        if value_overlap <= 0:
            st.success(
                f"**📋 Histogram result:** BENIGN and PortScan flows have **completely different** "
                f"`{selected_feature}` value ranges — they do not overlap at all. "
                f"BENIGN range: {b_min:,.3f} → {b_max:,.3f} | PortScan range: {p_min:,.3f} → {p_max:,.3f}. "
                f"**This feature alone can perfectly identify attack flows.**"
            )
        elif sep_score >= 55:
            st.success(
                f"**📋 Histogram result:** The two classes are **clearly separated**. "
                f"Most BENIGN flows cluster around {b_median:,.3f} while most PortScan flows cluster around {p_median:,.3f}. "
                f"The separation score for this feature is **{sep_score}/100** — a strong, reliable attack signal."
            )
        elif sep_score >= 30:
            st.info(
                f"**📋 Histogram result:** The two classes **partially overlap** in their distributions. "
                f"BENIGN flows are centred around {b_median:,.3f} and PortScan flows around {p_median:,.3f} "
                f"but there is a region of overlap. Separation score: **{sep_score}/100** — moderate signal."
            )
        else:
            st.warning(
                f"**📋 Histogram result:** The two classes **look very similar** in `{selected_feature}`. "
                f"Both classes are centred around similar values (BENIGN: {b_median:,.3f}, PortScan: {p_median:,.3f}). "
                f"Separation score: **{sep_score}/100** — this feature is not a useful attack indicator on its own."
            )

    with col_box:
        fig_box = px.box(
            plot_df,
            x="Label",
            y=selected_feature,
            color="Label",
            color_discrete_map={"BENIGN": "#3b82f6", "PortScan": "#ef4444"},
            title=f"Box Plot — {selected_feature} by Label",
        )
        st.plotly_chart(fig_box, use_container_width=True)
        st.caption(
            f"📦 **Box plot:** The box = middle 50% of flows (IQR). The line inside = median (typical value). "
            f"Whiskers show the full range. A tall gap between the two boxes means the feature strongly "
            f"separates normal traffic from attack traffic."
        )
        # Box plot result — based on IQR overlap
        box_gap = abs(b_median - p_median)
        boxes_overlap = not (p_q3 < b_q1 or b_q3 < p_q1)   # True if the IQR boxes overlap
        if not boxes_overlap:
            st.success(
                f"**📋 Box plot result:** The IQR boxes for BENIGN and PortScan **do not touch** — "
                f"the typical 50% of BENIGN flows ({b_q1:,.3f}–{b_q3:,.3f}) and "
                f"PortScan flows ({p_q1:,.3f}–{p_q3:,.3f}) occupy completely different value bands. "
                f"**Conclusion:** `{selected_feature}` is a highly reliable separator — "
                f"most flows can be classified by this feature alone."
            )
        elif box_gap > max(b_iqr, p_iqr):
            st.success(
                f"**📋 Box plot result:** The median gap ({box_gap:,.3f}) is larger than the spread of either class "
                f"(BENIGN IQR: {b_iqr:,.3f}, PortScan IQR: {p_iqr:,.3f}). "
                f"Even though the boxes slightly touch, the **centres are far apart** — "
                f"`{selected_feature}` is a strong class separator."
            )
        elif box_gap > 0:
            st.info(
                f"**📋 Box plot result:** The boxes **overlap** but the medians still differ "
                f"(BENIGN: {b_median:,.3f}, PortScan: {p_median:,.3f}, gap: {box_gap:,.3f}). "
                f"PortScan values tend to be {direction_word} but there is too much overlap for this feature to work alone. "
                f"It is most useful when combined with other features."
            )
        else:
            st.warning(
                f"**📋 Box plot result:** The medians are **identical** for both classes ({b_median:,.3f}). "
                f"`{selected_feature}` cannot distinguish BENIGN from PortScan traffic."
            )

    st.markdown("---")

    # -----------------------------------------------------------------------
    # Summary Statistics by Class — enriched with Separation Score column
    # -----------------------------------------------------------------------
    st.subheader("Summary Statistics by Class")
    st.caption(
        "📋 This table compares the key statistics of the selected feature for BENIGN vs PortScan flows. "
        "The **Separation Score (0–100)** column is the most important — it tells you at a glance "
        "how well this feature distinguishes the two classes. "
        "**80–100 = excellent signal | 55–79 = good | 30–54 = moderate | 0–29 = weak.**"
    )

    # Build enriched stats table
    stats_table = pd.DataFrame([
        {
            "Class":             "BENIGN (normal traffic)",
            "Mean":              round(b_mean, 4),
            "Median":            round(b_median, 4),
            "Std Dev":           round(b_std, 4),
            "Min":               round(b_min, 4),
            "Max":               round(b_max, 4),
            "IQR (25th–75th %)": f"{b_q1:,.3f} → {b_q3:,.3f}",
            "Separation Score":  f"{sep_score}/100 — {sep_label}",
        },
        {
            "Class":             "PortScan (attack traffic)",
            "Mean":              round(p_mean, 4),
            "Median":            round(p_median, 4),
            "Std Dev":           round(p_std, 4),
            "Min":               round(p_min, 4),
            "Max":               round(p_max, 4),
            "IQR (25th–75th %)": f"{p_q1:,.3f} → {p_q3:,.3f}",
            "Separation Score":  f"{sep_score}/100 — {sep_label}",
        },
    ]).set_index("Class")
    st.dataframe(stats_table, use_container_width=True)

    # -----------------------------------------------------------------------
    # Separation Score verification — step-by-step from table values
    # -----------------------------------------------------------------------
    with st.expander("🔢 How is the Separation Score calculated? (Verify it yourself)", expanded=True):
        median_gap   = abs(b_median - p_median)
        step_pooled  = ((b_std ** 2 + p_std ** 2) / 2) ** 0.5
        step_d       = median_gap / (step_pooled + 1e-9)
        step_raw     = step_d * 50
        step_capped  = min(100.0, step_raw)

        st.markdown(
            "The Separation Score is calculated from the **Median** and **Std Dev** columns "
            "you can already see in the table above. Here is the working, step by step:\n\n"
            "---\n"
            f"**Step 1 — Median gap** *(how far apart are the typical values?)*\n\n"
            f"> |BENIGN Median − PortScan Median| = |{b_median:,.4f} − {p_median:,.4f}| = **{median_gap:,.4f}**\n\n"
            "---\n"
            f"**Step 2 — Pooled standard deviation** *(how spread out are both classes together?)*\n\n"
            f"> √( (BENIGN Std² + PortScan Std²) ÷ 2 ) = √( ({b_std:,.4f}² + {p_std:,.4f}²) ÷ 2 ) = **{step_pooled:,.4f}**\n\n"
            "---\n"
            f"**Step 3 — Cohen's d** *(the gap in units of the combined spread)*\n\n"
            f"> Median gap ÷ Pooled Std = {median_gap:,.4f} ÷ {step_pooled:,.4f} = **{step_d:,.4f}**\n\n"
            f"> 📌 Interpretation of Cohen's d:\n"
            f"> - d < 0.2 → Negligible difference\n"
            f"> - d 0.2–0.5 → Small difference\n"
            f"> - d 0.5–0.8 → Medium difference\n"
            f"> - d 0.8–1.2 → Large difference\n"
            f"> - d > 1.2 → Very large difference\n"
            f"> - **This feature: d = {step_d:,.2f} → "
            + (
                "**Negligible**" if step_d < 0.2 else
                "**Small**"      if step_d < 0.5 else
                "**Medium**"     if step_d < 0.8 else
                "**Large**"      if step_d < 1.2 else
                "**Very large**"
            )
            + "**\n\n"
            "---\n"
            f"**Step 4 — Convert to 0–100 score** *(scaled so d = 2 gives score = 100)*\n\n"
            f"> Cohen's d × 50 = {step_d:,.4f} × 50 = {step_raw:,.1f}\n"
            f"> Capped at 100 → **{step_capped}/100**\n\n"
            "---\n"
            f"**Final Separation Score: {sep_score}/100 — {sep_label}**\n\n"
            f"> The score of **{sep_score}** means: for every unit of combined spread between the two classes, "
            f"the medians are **{step_d:,.2f} standard deviations apart**. "
            + (
                f"This is a **very strong separation** — the two classes behave completely differently on `{selected_feature}`."
                if step_d >= 1.2 else
                f"This is a **large separation** — `{selected_feature}` reliably distinguishes the two classes."
                if step_d >= 0.8 else
                f"This is a **medium separation** — `{selected_feature}` is a partial but not perfect separator."
                if step_d >= 0.5 else
                f"This is a **small or negligible separation** — `{selected_feature}` barely distinguishes the two classes."
            )
        )

    # -----------------------------------------------------------------------
    # Detailed plain-English result analysis
    # -----------------------------------------------------------------------
    st.markdown("#### 📋 Analysis of Results")

    # -- Separation Score callout
    if sep_color == "success":
        st.success(
            f"**Separation Score: {sep_score}/100 — {sep_label}**\n\n"
            f"`{selected_feature}` is a **strong discriminator** between normal and attack traffic. "
            f"PortScan flows have a {direction_icon} **{direction_word}** typical value ({p_median:,.4f}) "
            f"compared to BENIGN flows ({b_median:,.4f}). "
            f"A score above 55/100 means this feature is statistically reliable for identifying attacks."
        )
    elif sep_color == "info":
        st.info(
            f"**Separation Score: {sep_score}/100 — {sep_label}**\n\n"
            f"`{selected_feature}` shows a **partial difference** between the classes. "
            f"PortScan flows tend to be {direction_icon} **{direction_word}** ({p_median:,.4f}) "
            f"compared to BENIGN ({b_median:,.4f}), but the overlap is too large to rely on this feature alone. "
            f"Combine it with other features for a reliable signal."
        )
    else:
        st.warning(
            f"**Separation Score: {sep_score}/100 — {sep_label}**\n\n"
            f"`{selected_feature}` **does not reliably separate** the two classes. "
            f"The typical values are very similar: BENIGN median = {b_median:,.4f}, PortScan median = {p_median:,.4f}. "
            f"This feature has little value for detecting PortScan attacks."
        )

    # -- Mean vs Median interpretation
    b_skew_flag = abs(b_mean - b_median) > 0.5 * b_std if b_std > 0 else False
    p_skew_flag = abs(p_mean - p_median) > 0.5 * p_std if p_std > 0 else False
    st.markdown(
        f"**📐 Mean vs Median (what is the typical value?):**\n\n"
        f"- **BENIGN flows:** Mean = {b_mean:,.4f}, Median = {b_median:,.4f}"
        + (f" — ⚠️ *Mean is pulled away from median by extreme outlier flows.*" if b_skew_flag else " — ✅ *Mean and median are close; distribution is fairly symmetric.*")
        + f"\n- **PortScan flows:** Mean = {p_mean:,.4f}, Median = {p_median:,.4f}"
        + (f" — ⚠️ *Mean is pulled away from median by extreme outlier flows.*" if p_skew_flag else " — ✅ *Mean and median are close; distribution is fairly symmetric.*")
        + "\n\n> 💡 **Tip:** When mean ≠ median, use the **median** as the better representative value — "
        "it is not affected by a few very large or very small outlier flows."
    )

    # -- Spread / consistency interpretation
    b_cv = (b_std / (abs(b_mean) + 1e-9)) * 100   # coefficient of variation %
    p_cv = (p_std / (abs(p_mean) + 1e-9)) * 100
    b_cv_disp = min(b_cv, 999.0)
    p_cv_disp = min(p_cv, 999.0)
    st.markdown(
        f"**📏 Spread / Consistency (how predictable are the values?):**\n\n"
        f"- **BENIGN flows:** Std Dev = {b_std:,.4f} (variability = {b_cv_disp:.1f}% of the mean) — "
        + ("flows have *consistent* values." if b_cv_disp < 50 else "flows have *high variability* — normal traffic behaves differently flow to flow.")
        + f"\n- **PortScan flows:** Std Dev = {p_std:,.4f} (variability = {p_cv_disp:.1f}% of the mean) — "
        + ("flows have *consistent* values — the scanner behaves predictably." if p_cv_disp < 50 else "flows have *high variability* — different scan techniques may be in use.")
    )

    # -- Min/Max range interpretation
    full_range = max(b_max, p_max) - min(b_min, p_min)
    b_range_pct = round(((b_max - b_min) / (full_range + 1e-9)) * 100, 1)
    p_range_pct = round(((p_max - p_min) / (full_range + 1e-9)) * 100, 1)
    st.markdown(
        f"**🔢 Value Range (how wide do the values spread?):**\n\n"
        f"- **BENIGN flows** span {b_range_pct}% of the full combined range "
        f"({b_min:,.4f} → {b_max:,.4f}).\n"
        f"- **PortScan flows** span {p_range_pct}% of the full combined range "
        f"({p_min:,.4f} → {p_max:,.4f}).\n\n"
        + (
            "> ✅ **The two classes occupy different parts of the value range** — "
            "this further confirms the feature is a useful attack indicator."
            if value_overlap <= 0
            else
            f"> 📌 **Both classes share part of the value range** (overlap = {value_overlap:,.4f}) — "
            "some flow values could belong to either class, which is why the Separation Score is not 100."
        )
    )


# ===========================================================================
# PAGE 3 — Statistical Profiling
# ===========================================================================
elif page == "📊 Statistical Profiling":
    st.title("Statistical Profiling")
    st.caption(
        "Deep statistical comparison between BENIGN and PortScan flows across every feature. "
        "This page reveals the numerical fingerprint of an attack."
    )

    sp = load_statistical_profile()

    # Load actual feature data for real quantile computation
    # (mean ± z*std approximation fails badly for skewed distributions)
    @st.cache_data
    def load_feature_data_for_profiling():
        df = pd.read_parquet("data/processed/features_engineered.parquet")
        df["Label"] = df["Label"].astype(str)
        # Bring back Destination Port if it was dropped
        if "Destination Port" not in df.columns:
            clean = pd.read_parquet("data/processed/clean_dataset.parquet")
            if "Destination Port" in clean.columns:
                df["Destination Port"] = clean["Destination Port"].values
        return df

    feat_df = load_feature_data_for_profiling()

    # Feature selector — use 'feature' column
    # Only show features that exist in the actual DataFrame
    available_feats = [f for f in sp["feature"].tolist() if f in feat_df.columns]
    selected_feat = st.selectbox("Select a feature for percentile view", options=available_feats)

    row = sp[sp["feature"] == selected_feat].iloc[0]

    # Pre-compute stats from the profile row (mean/median/std for display)
    b_med  = float(row["benign_median"])
    p_med  = float(row["portscan_median"])
    b_mean = float(row["benign_mean"])
    p_mean = float(row["portscan_mean"])
    b_std  = float(row["benign_std"])
    p_std  = float(row["portscan_std"])
    b_min  = float(row["benign_min"])
    p_min  = float(row["portscan_min"])
    b_max  = float(row["benign_max"])
    p_max  = float(row["portscan_max"])

    # Compute pooled Cohen's d for this feature
    pooled_sp   = ((b_std ** 2 + p_std ** 2) / 2) ** 0.5 + 1e-9
    cohens_d_sp = abs(b_med - p_med) / pooled_sp
    sep_sp      = min(100, round(cohens_d_sp * 50, 1))
    direction   = "lower" if p_med < b_med else "higher"
    dir_icon    = "⬇️" if p_med < b_med else "⬆️"

    # -----------------------------------------------------------------------
    # REAL percentiles from actual data — no approximation
    # mean ± z*std fails completely for skewed features (e.g. Destination Port)
    # and produces impossible negative values.
    # -----------------------------------------------------------------------
    percentile_labels = ["p10", "p25", "p50", "p75", "p90"]
    pct_values        = [0.10,  0.25,  0.50,  0.75,  0.90]

    b_series = feat_df[feat_df["Label"] == "BENIGN"][selected_feat].dropna()
    p_series = feat_df[feat_df["Label"] == "PortScan"][selected_feat].dropna()

    benign_pctls   = [float(b_series.quantile(q)) for q in pct_values]
    portscan_pctls = [float(p_series.quantile(q)) for q in pct_values]

    pctl_df = pd.DataFrame({
        "Percentile": percentile_labels * 2,
        "Value":      benign_pctls + portscan_pctls,
        "Class":      ["BENIGN"] * 5 + ["PortScan"] * 5,
    })

    st.markdown(
        f"💡 **What you're looking at:** The chart below shows the statistical spread of `{selected_feat}` "
        "at five percentile levels (p10 to p90) for both BENIGN and PortScan flows. "
        "**p50 is the median** — the most reliable central value. "
        "If the red (PortScan) bars are consistently higher or lower than the blue (BENIGN) bars "
        "across **all** percentiles, the feature has a strong, consistent attack signal — not just an outlier effect."
    )

    fig_pctls = px.bar(
        pctl_df,
        x="Percentile",
        y="Value",
        color="Class",
        barmode="group",
        color_discrete_map={"BENIGN": "#3b82f6", "PortScan": "#ef4444"},
        title=f"Percentile Comparison — {selected_feat}",
        labels={"Value": selected_feat},
    )
    st.plotly_chart(fig_pctls, use_container_width=True)

    # --- Per-percentile insight rows ---
    st.caption("📐 **Reading the chart — what each bar pair means:**")

    pctl_insight_data = []
    pctl_descriptions = {
        "p10": "10% of flows are below this value (bottom 10%)",
        "p25": "25% of flows are below this value (lower quarter)",
        "p50": "Median — exactly half the flows are below this (most reliable typical value)",
        "p75": "75% of flows are below this value (upper quarter)",
        "p90": "90% of flows are below this value (top 10% threshold)",
    }
    for label, b_val, p_val in zip(percentile_labels, benign_pctls, portscan_pctls):
        gap     = p_val - b_val          # positive = PortScan higher, negative = PortScan lower
        abs_gap = abs(gap)
        combined = max(abs(b_val), abs(p_val), 1e-9)
        rel_gap_pct = min(abs_gap / combined * 100, 9999)

        # Per-percentile direction — independent of the overall median direction
        p_dir      = "higher" if gap > 0 else "lower"
        p_dir_word = "above" if gap > 0 else "below"

        if abs_gap < 1e-6:
            verdict = "🟡 **Identical** — both classes have the same value at this percentile."
            detail  = (
                f"BENIGN = {b_val:,.3f} | PortScan = {p_val:,.3f}. "
                "No useful signal at this percentile level."
            )
        elif rel_gap_pct > 200:
            mult = round(max(abs(p_val), 1e-9) / max(abs(b_val), 1e-9), 1) if gap > 0 \
                   else round(max(abs(b_val), 1e-9) / max(abs(p_val), 1e-9), 1)
            verdict = f"🔴 **Very large gap** — PortScan is **{p_dir}** BENIGN at this percentile."
            detail  = (
                f"BENIGN = {b_val:,.3f} | PortScan = {p_val:,.3f}. "
                f"PortScan flows are roughly **{mult:.0f}× {p_dir}** than BENIGN flows here — "
                f"an extremely strong, unmistakeable difference. "
                f"This level contributes a very strong attack signal."
            )
        elif rel_gap_pct > 50:
            verdict = f"🔴 **Large gap** — PortScan is **{rel_gap_pct:.0f}% {p_dir}** than BENIGN at this percentile."
            detail  = (
                f"BENIGN = {b_val:,.3f} | PortScan = {p_val:,.3f}. "
                f"A {rel_gap_pct:.0f}% difference at {label} means the attack traffic sits clearly "
                f"{p_dir_word} normal traffic here — a reliable, consistent signal."
            )
        elif rel_gap_pct > 15:
            verdict = f"🟠 **Moderate gap** — PortScan is **{rel_gap_pct:.0f}% {p_dir}** than BENIGN at this percentile."
            detail  = (
                f"BENIGN = {b_val:,.3f} | PortScan = {p_val:,.3f}. "
                f"A {rel_gap_pct:.0f}% difference is noticeable — PortScan flows are generally "
                f"{p_dir_word} normal traffic — but some flows from both classes overlap here."
            )
        else:
            verdict = f"🟢 **Small gap** — only {rel_gap_pct:.1f}% difference at this percentile."
            detail  = (
                f"BENIGN = {b_val:,.3f} | PortScan = {p_val:,.3f}. "
                f"The two classes are nearly identical at {label} — "
                "this level adds little discriminating power for detecting attacks."
            )
        pctl_insight_data.append({
            "Percentile": label,
            "What it means": pctl_descriptions[label],
            "BENIGN value": f"{b_val:,.4f}",
            "PortScan value": f"{p_val:,.4f}",
            "Insight": verdict,
            "Detail": detail,
        })

    pctl_insight_df = pd.DataFrame(pctl_insight_data).set_index("Percentile")
    st.dataframe(pctl_insight_df[["What it means", "BENIGN value", "PortScan value", "Insight"]], use_container_width=True)

    # Count how many percentile levels show a large gap
    large_gap_count = sum(
        1 for _, b_val, p_val in zip(percentile_labels, benign_pctls, portscan_pctls)
        if abs(p_val - b_val) / max(abs(b_val), abs(p_val), 1e-9) * 100 > 50
        or abs(p_val - b_val) / max(abs(b_val), abs(p_val), 1e-9) * 100 > 200
    )

    if large_gap_count >= 4:
        st.success(
            f"**📋 Percentile chart insight for `{selected_feat}`:** "
            f"PortScan flows are {dir_icon} **{direction}** than BENIGN flows at **{large_gap_count} out of 5** percentile levels. "
            f"This is a **consistent, cross-distribution signal** — not just present at extremes. "
            f"Separation Score: **{sep_sp}/100**. "
            f"The consistent shift from p10 to p90 means this feature reliably flags attack traffic "
            f"regardless of whether a flow is a 'typical' or 'extreme' example. "
            + (f"PortScan values are tightly consistent (Std Dev = {p_std:,.4f}) — the scanner behaves predictably." if p_std < b_std
               else f"PortScan values vary more than BENIGN (Std Dev = {p_std:,.4f} vs {b_std:,.4f}) — different scan intensities are present.")
        )
    elif large_gap_count >= 2:
        st.info(
            f"**📋 Percentile chart insight for `{selected_feat}`:** "
            f"PortScan flows are {dir_icon} **{direction}** at **{large_gap_count} out of 5** percentile levels. "
            f"The gap is **partial** — present in some parts of the distribution but not throughout. "
            f"Separation Score: **{sep_sp}/100**. "
            f"This feature is a moderate signal — useful in combination with others."
        )
    else:
        st.warning(
            f"**📋 Percentile chart insight for `{selected_feat}`:** "
            f"The two classes look similar across most percentile levels. "
            f"Separation Score: **{sep_sp}/100**. "
            f"`{selected_feat}` is not a strong standalone indicator for PortScan detection."
        )

    # Expandable detail for each percentile level
    with st.expander("🔍 Detailed insight for each percentile level"):
        for item in pctl_insight_data:
            st.markdown(
                f"**{item['Percentile']} — {item['What it means']}**\n\n"
                f"{item['Insight']}\n\n"
                f"{item['Detail']}"
            )
            st.markdown("---")

    st.markdown("---")

    # Inter-class comparison table
    st.subheader("Full Inter-Class Statistical Comparison")
    st.caption(
        "📋 Every row is one network flow feature. The columns show mean, median, std, min, and max "
        "separately for BENIGN and PortScan flows. "
        "The **Insight** and **Signal Strength** columns are auto-computed — they tell you in plain English "
        "what each feature's statistics reveal about PortScan behaviour."
    )

    # Build enriched table with dynamic insights computed from the data
    sp_enriched = sp.copy()

    def _cohen_d_row(row):
        ps = ((row["benign_std"] ** 2 + row["portscan_std"] ** 2) / 2) ** 0.5 + 1e-9
        return abs(row["benign_median"] - row["portscan_median"]) / ps

    def _signal_strength(d):
        score = min(100, round(d * 50, 0))
        if score >= 80:   return f"{score:.0f}/100 — Excellent ✅"
        elif score >= 55: return f"{score:.0f}/100 — Good ✅"
        elif score >= 30: return f"{score:.0f}/100 — Moderate 🟠"
        else:             return f"{score:.0f}/100 — Weak 🟡"

    def _plain_insight(row, d):
        b_med = row["benign_median"]
        p_med = row["portscan_median"]
        p_std = row["portscan_std"]
        b_std = row["benign_std"]
        direction = "lower" if p_med < b_med else "higher"

        # Describe the gap in human terms without runaway percentages
        abs_gap   = abs(p_med - b_med)
        ref_val   = max(abs(b_med), 1e-9)
        rel_ratio = abs_gap / ref_val

        if rel_ratio > 10:
            gap_desc = f"PortScan is vastly {direction} (>{rel_ratio:.0f}× difference)"
        elif rel_ratio > 1:
            gap_desc = f"PortScan is {rel_ratio:.1f}× {direction} than BENIGN"
        elif rel_ratio > 0.1:
            gap_desc = f"PortScan is {rel_ratio*100:.0f}% {direction} than BENIGN"
        else:
            gap_desc = f"Near-identical values in both classes"

        consistency = (
            "scanner is highly consistent" if p_std < b_std * 0.5
            else "scanner shows varied behaviour" if p_std > b_std * 2
            else "moderate consistency"
        )
        return f"{gap_desc}; {consistency}."

    sp_enriched["Cohen's d"] = sp_enriched.apply(_cohen_d_row, axis=1).round(3)
    sp_enriched["Signal Strength"] = sp_enriched["Cohen's d"].apply(_signal_strength)
    sp_enriched["Insight"] = sp_enriched.apply(lambda r: _plain_insight(r, r["Cohen's d"]), axis=1)

    # Sort by Cohen's d descending so the most informative features appear first
    sp_sorted = sp_enriched.sort_values("Cohen's d", ascending=False).reset_index(drop=True)

    st.dataframe(
        sp_sorted[["feature", "benign_median", "portscan_median", "benign_std", "portscan_std",
                   "Cohen's d", "Signal Strength", "Insight"]],
        use_container_width=True,
        column_config={
            "feature":          st.column_config.TextColumn("Feature"),
            "benign_median":    st.column_config.NumberColumn("BENIGN Median",   format="%.4f"),
            "portscan_median":  st.column_config.NumberColumn("PortScan Median", format="%.4f"),
            "benign_std":       st.column_config.NumberColumn("BENIGN Std Dev",  format="%.4f"),
            "portscan_std":     st.column_config.NumberColumn("PortScan Std Dev",format="%.4f"),
            "Cohen's d":        st.column_config.NumberColumn("Cohen's d",       format="%.3f"),
            "Signal Strength":  st.column_config.TextColumn("Signal Strength (0–100)"),
            "Insight":          st.column_config.TextColumn("Plain-English Insight"),
        },
    )

    # Dynamic result block computed from the actual data
    top5 = sp_sorted.head(5)
    n_excellent = int((sp_enriched["Cohen's d"] >= 1.6).sum())   # d>=1.6 → score 80+
    n_good      = int(((sp_enriched["Cohen's d"] >= 1.1) & (sp_enriched["Cohen's d"] < 1.6)).sum())
    n_weak      = int((sp_enriched["Cohen's d"] < 0.6).sum())
    top1 = top5.iloc[0]

    insight_lines = []
    for _, r in top5.iterrows():
        b_m = r["benign_median"]
        p_m = r["portscan_median"]
        d   = r["Cohen's d"]
        direction_w = "lower" if p_m < b_m else "higher"
        abs_gap = abs(p_m - b_m)
        ref = max(abs(b_m), 1e-9)
        ratio = abs_gap / ref
        if ratio > 10:
            gap_text = f"vastly {direction_w} (>{ratio:.0f}× gap)"
        elif ratio > 1:
            gap_text = f"{ratio:.1f}× {direction_w}"
        else:
            gap_text = f"{ratio*100:.0f}% {direction_w}"
        insight_lines.append(
            f"- **`{r['feature']}`** (d = {d:.2f}) — PortScan median is {gap_text} than BENIGN. {r['Insight'].split(';')[1].strip().capitalize() if ';' in r['Insight'] else ''}"
        )

    top1_d     = float(top1["Cohen's d"])
    top1_feat  = str(top1["feature"])
    sep_verdict = (
        "**extremely far apart**" if top1_d >= 1.2 else
        "**clearly separated**"  if top1_d >= 0.8 else
        "**moderately separated**"
    )
    st.success(
        f"**📋 Inter-class table insight — Top 5 most separating features:**\n\n"
        + "\n".join(insight_lines)
        + f"\n\n**Overall picture:** Out of all features, **{n_excellent}** have an Excellent signal "
        f"(score ≥ 80/100), **{n_good}** are Good, and **{n_weak}** are Weak (score < 30/100). "
        f"The table is sorted by signal strength — scroll down to see features with weaker discrimination. "
        f"**Key takeaway:** `{top1_feat}` is the single most powerful statistical separator "
        f"with a Cohen's d of {top1_d:.2f} — meaning the two classes are "
        + sep_verdict
        + " on this feature."
    )

    st.markdown("---")

    # Top 5 most discriminating features
    st.subheader("🏆 Top 5 Most Discriminating Features")
    st.caption(
        "These features were identified by the Mann-Whitney U statistical test in Phase 2. "
        "The effect size (0 to 1) measures how completely the two classes separate on that feature. "
        "An effect size above 0.8 means the feature almost perfectly separates BENIGN from PortScan traffic."
    )
    st.info(
        "**Top 5 Most Discriminating Features (Mann-Whitney U — by effect size)**\n\n"
        "1. `Bwd Packets/s` — effect size **0.879** ✦ *PortScan sends packets but rarely receives replies — "
        "backward packet rate is near zero in scans.*\n"
        "2. `Fwd Packet Length Mean` — effect size **0.863** ✦ *PortScan probes carry almost no payload "
        "(~0 bytes) whereas normal flows send data (~88 bytes).*\n"
        "3. `Avg Fwd Segment Size` — effect size **0.863** ✦ *Same signal as above — "
        "attack probes are tiny, empty TCP segments.*\n"
        "4. `Subflow Fwd Bytes` — effect size **0.863** ✦ *Confirms PortScan flows transfer "
        "near-zero data in the forward direction.*\n"
        "5. `Total Length of Fwd Packets` — effect size **0.863** ✦ *PortScan packets have "
        "no payload — attackers only need a TCP handshake response, not actual data.*"
    )
    st.success(
        "**📋 Result — What this tells us about the attack:**\n\n"
        "All top 5 features point to the same underlying truth: **PortScan traffic is designed to be fast, "
        "small, and one-sided.** The attacker sends tiny empty probes as quickly as possible to as many "
        "ports as possible, and waits only briefly for a response. Normal (BENIGN) traffic does the opposite — "
        "it establishes proper connections, exchanges real data, and receives meaningful responses.\n\n"
        "**In plain terms:** A PortScan looks like someone rapidly knocking on hundreds of doors without "
        "waiting to see if anyone answers — just checking which doors exist."
    )


# ===========================================================================
# PAGE 4 — Risk Scoring
# ===========================================================================
elif page == "🎯 Risk Scoring":
    st.title("Risk Scoring")
    st.caption(
        "Every network flow receives a Risk Score from 0 (safe) to 100 (critical threat). "
        "The score is built from 5 statistical rules — no machine learning required. "
        "Each rule contributes up to 20 points based on how closely a flow matches known PortScan behaviour."
    )
    st.markdown(
        "**🧮 How the score works:** 5 rules, each worth 0–20 points, are summed for a total of 0–100. "
        "| Rule | Feature | Signal |\n"
        "|---|---|---|\n"
        "| 1 | Flow Duration | Very short flows (< 1ms) score higher — PortScans are fast |\n"
        "| 2 | SYN/RST Ratio | High SYN with RST replies indicates a scan handshake pattern |\n"
        "| 3 | Bytes Per Packet | Tiny packets (probe-only) indicate no real data transfer |\n"
        "| 4 | Packet Rate Asymmetry | Sending far more than receiving is a scan signature |\n"
        "| 5 | Short Flow Flag | Binary: flows under 1ms get the full 20 points |"
    )

    scored = load_scored_dataset()

    st.markdown("---")

    # Risk score overlay histogram
    st.subheader("Risk Score Distribution by Label")
    st.caption(
        "📊 **What this chart shows:** Each bar represents a bucket of Risk Scores (0–100). "
        "Blue = BENIGN flows, Red = PortScan flows. "
        "Ideally the red bars cluster at the right (high scores) and the blue bars at the left (low scores). "
        "Any overlap between the two colours is the grey area where the scoring engine is less certain."
    )
    fig_rscore = px.histogram(
        scored,
        x="Risk_Score",
        color="Label",
        barmode="overlay",
        opacity=0.6,
        nbins=50,
        color_discrete_map={"BENIGN": "#3b82f6", "PortScan": "#ef4444"},
        title="Risk Score Distribution — BENIGN vs PortScan",
    )
    st.plotly_chart(fig_rscore, use_container_width=True)

    ps_mean = scored[scored["Label"] == "PortScan"]["Risk_Score"].mean()
    bn_mean = scored[scored["Label"] == "BENIGN"]["Risk_Score"].mean()
    ps_min  = scored[scored["Label"] == "PortScan"]["Risk_Score"].min()
    ps_max  = scored[scored["Label"] == "PortScan"]["Risk_Score"].max()
    bn_min  = scored[scored["Label"] == "BENIGN"]["Risk_Score"].min()
    bn_max  = scored[scored["Label"] == "BENIGN"]["Risk_Score"].max()
    ps_at100 = int((scored[scored["Label"] == "PortScan"]["Risk_Score"] == 100).sum())
    ps_total_h = int(scored[scored["Label"] == "PortScan"].shape[0])

    # Explain Rule 2 driving BENIGN scores up
    rule_cols_check = [c for c in ["Score_Rule2"] if c in scored.columns]
    bn_rule2_mean = float(scored[scored["Label"] == "BENIGN"]["Score_Rule2"].mean()) if rule_cols_check else 0.0

    st.caption(
        f"🎯 **Score story:** PortScan flows average **{ps_mean:.1f}/100** (mostly clustered at 100). "
        f"BENIGN flows average **{bn_mean:.1f}/100** — higher than expected, explained below."
    )
    st.success(
        f"**📋 Result — Risk Score Distribution:**\n\n"
        f"- **PortScan flows:** {ps_at100:,} out of {ps_total_h:,} ({ps_at100/ps_total_h*100:.1f}%) "
        f"scored the maximum **100/100**. Score range: {ps_min:.0f}–{ps_max:.0f}. "
        f"The scoring engine identifies nearly every attack with maximum confidence.\n\n"
        f"- **BENIGN flows:** Average score is {bn_mean:.1f}/100 — higher than expected for normal traffic. "
        f"This is because **Rule 2 (SYN/RST Ratio)** gives almost all flows 20/20 regardless of class "
        f"(BENIGN Rule 2 mean = {bn_rule2_mean:.1f}/20). "
        f"This means BENIGN flows start at a high baseline and only separate from PortScan on the other 4 rules.\n\n"
        f"**Conclusion:** The {ps_mean - bn_mean:.1f}-point average gap confirms the engine successfully "
        f"distinguishes attack from normal traffic. The BENIGN score being elevated is a known characteristic "
        f"of Rule 2 — it reflects that SYN/RST ratios are common in both attack and normal TCP traffic."
    )

    st.markdown("---")
    col_pie, col_stacked = st.columns(2)

    # Risk level pie chart
    with col_pie:
        level_counts = scored["Risk_Level"].value_counts().reset_index()
        level_counts.columns = ["Risk_Level", "Count"]
        fig_pie = px.pie(
            level_counts,
            names="Risk_Level",
            values="Count",
            title="Risk Level Distribution (All Flows)",
            color_discrete_sequence=px.colors.sequential.RdBu,
        )
        st.plotly_chart(fig_pie, use_container_width=True)
        st.caption(
            "🥧 **Pie chart:** Proportion of all 10,000 flows (BENIGN + PortScan combined) in each risk band. "
            "0–24 = Low | 25–49 = Medium | 50–74 = High | 75–100 = Critical."
        )
        high_crit  = scored[scored["Risk_Level"].isin(["High", "Critical"])].shape[0]
        critical_n = scored[scored["Risk_Level"] == "Critical"].shape[0]
        low_med    = scored[scored["Risk_Level"].isin(["Low", "Medium"])].shape[0]
        hc_pct     = high_crit / len(scored) * 100
        crit_pct   = critical_n / len(scored) * 100
        st.success(
            f"**📋 Conclusion — Risk Level Pie:**\n\n"
            f"- **Critical** (score 75–100): **{crit_pct:.1f}%** of all flows ({critical_n:,}) — "
            "this slice is dominated by PortScan attacks.\n"
            f"- **High + Critical combined:** {hc_pct:.1f}% of all flows ({high_crit:,}).\n"
            f"- **Low + Medium combined:** only {100-hc_pct:.1f}% ({low_med:,} flows).\n\n"
            "**What this means:** The Critical slice is very large because nearly all 5,000 PortScan flows "
            "score 100/100. The absence of a large Low/Medium slice in a healthy network would indicate "
            "near-zero attack presence — here the dominance of Critical confirms heavy, sustained attack activity."
        )

    # Stacked bar: Risk_Level by Label
    with col_stacked:
        stacked_df = (
            scored.groupby(["Label", "Risk_Level"])
            .size()
            .reset_index(name="Count")
        )
        fig_stacked = px.bar(
            stacked_df,
            x="Label",
            y="Count",
            color="Risk_Level",
            barmode="stack",
            title="Risk Level Breakdown by Label",
            color_discrete_sequence=px.colors.sequential.Reds,
        )
        st.plotly_chart(fig_stacked, use_container_width=True)
        st.caption(
            "📊 **Stacked bar:** How risk levels distribute *inside* each class separately. "
            "The ideal pattern: PortScan bar = almost entirely Critical (dark), "
            "BENIGN bar = mostly Low/Medium (light)."
        )
        ps_hc    = scored[(scored["Label"] == "PortScan") & scored["Risk_Level"].isin(["High", "Critical"])].shape[0]
        ps_crit  = scored[(scored["Label"] == "PortScan") & (scored["Risk_Level"] == "Critical")].shape[0]
        bn_hc    = scored[(scored["Label"] == "BENIGN")   & scored["Risk_Level"].isin(["High", "Critical"])].shape[0]
        bn_crit  = scored[(scored["Label"] == "BENIGN")   & (scored["Risk_Level"] == "Critical")].shape[0]
        bn_low   = scored[(scored["Label"] == "BENIGN")   & scored["Risk_Level"].isin(["Low", "Medium"])].shape[0]
        ps_total = scored[scored["Label"] == "PortScan"].shape[0]
        bn_total = scored[scored["Label"] == "BENIGN"].shape[0]
        st.success(
            f"**📋 Conclusion — Risk Level by Label:**\n\n"
            f"**PortScan flows ({ps_total:,} total):**\n"
            f"- Critical: {ps_crit:,} ({ps_crit/ps_total*100:.1f}%) — engine correctly flags nearly all attacks at maximum severity.\n"
            f"- High + Critical: {ps_hc:,} ({ps_hc/ps_total*100:.1f}%) — detection rate.\n\n"
            f"**BENIGN flows ({bn_total:,} total):**\n"
            f"- Critical: {bn_crit:,} ({bn_crit/bn_total*100:.1f}%) — these are false positives.\n"
            f"- High + Critical: {bn_hc:,} ({bn_hc/bn_total*100:.1f}%) — false positive rate.\n"
            f"- Low + Medium: {bn_low:,} ({bn_low/bn_total*100:.1f}%) — correctly scored as low-risk.\n\n"
            f"**Conclusion:** The engine achieves {ps_hc/ps_total*100:.1f}% detection rate on attacks "
            f"but has a {bn_hc/bn_total*100:.1f}% false positive rate on BENIGN flows. "
            "The false positives are driven by Rule 2 (SYN/RST Ratio = 20/20 for most flows) and "
            "Rule 4 (Packet Rate Asymmetry), which fire on some normal TCP traffic. "
            "These flows should be reviewed manually before acting on the score."
        )

    st.markdown("---")

    # -----------------------------------------------------------------------
    # Port-Level Attack Intelligence
    # -----------------------------------------------------------------------
    st.subheader("🔌 Port-Level Attack Intelligence")
    st.markdown(
        "This section provides a full technical breakdown of **which ports were attacked, "
        "how intensely, with what risk confidence, and what the attack probes looked like** "
        "at a network level. Use this to prioritise hardening and monitoring efforts."
    )

    portscan_df = scored[scored["Label"] == "PortScan"].copy()
    if "Destination Port" not in portscan_df.columns:
        clean_tmp = pd.read_parquet("data/processed/clean_dataset.parquet")
        portscan_df["Destination Port"] = clean_tmp.loc[portscan_df.index, "Destination Port"].values \
            if "Destination Port" in clean_tmp.columns else None

    if "Destination Port" in portscan_df.columns and portscan_df["Destination Port"].notna().any():

        # ---- Known service names for well-known ports
        SERVICE_MAP = {
            20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
            53: "DNS", 80: "HTTP", 110: "POP3", 111: "RPC", 135: "MS-RPC",
            139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP",
            443: "HTTPS", 445: "SMB", 512: "rexec", 513: "rlogin",
            514: "rsh", 515: "LPD", 587: "SMTP-S", 631: "IPP",
            720: "unknown-720", 993: "IMAPS", 995: "POP3S",
            1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5900: "VNC",
            6667: "IRC", 8080: "HTTP-alt", 9898: "unknown-9898",
        }

        # ---- Port category helper
        def port_category(p):
            if p <= 1023:   return "Well-Known (0–1023)"
            elif p <= 49151: return "Registered (1024–49151)"
            else:            return "Dynamic/Ephemeral (49152–65535)"

        # ---- Aggregate per port
        agg_dict = {
            "Attack_Flows":     ("Risk_Score", "count"),
            "Mean_Risk_Score":  ("Risk_Score", "mean"),
            "Min_Risk_Score":   ("Risk_Score", "min"),
            "Max_Risk_Score":   ("Risk_Score", "max"),
        }
        for rc in ["Score_Rule1","Score_Rule2","Score_Rule3","Score_Rule4","Score_Rule5"]:
            if rc in portscan_df.columns:
                agg_dict[f"Mean_{rc}"] = (rc, "mean")
        for fc in ["Flow Duration","Bytes_Per_Packet","Pkt_Rate_Asymmetry","SYN_RST_Ratio"]:
            if fc in portscan_df.columns:
                agg_dict[f"Mean_{fc.replace(' ','_')}"] = (fc, "mean")

        port_full = (
            portscan_df.groupby("Destination Port")
            .agg(**agg_dict)
            .reset_index()
        )
        port_full["Port_Category"]   = port_full["Destination Port"].apply(port_category)
        port_full["Service"]         = port_full["Destination Port"].apply(
            lambda p: SERVICE_MAP.get(int(p), f"Port {int(p)}")
        )
        port_full["Mean_Risk_Score"] = port_full["Mean_Risk_Score"].round(1)
        port_full["PVI"]             = (port_full["Attack_Flows"] * port_full["Mean_Risk_Score"]).round(0)
        port_full_sorted = port_full.sort_values("Attack_Flows", ascending=False)
        top20_ports      = port_full_sorted.head(20).copy()

        total_ps_flows   = int(port_full["Attack_Flows"].sum())
        total_uniq_ports = len(port_full)
        top20_flows      = int(top20_ports["Attack_Flows"].sum())
        top20_pct        = top20_flows / total_ps_flows * 100

        # ---- Category breakdown
        cat_summary = port_full.groupby("Port_Category").agg(
            Ports=("Destination Port","count"),
            Flows=("Attack_Flows","sum"),
            Mean_Risk=("Mean_Risk_Score","mean"),
        ).reset_index()
        cat_summary["Flow_%"] = (cat_summary["Flows"] / total_ps_flows * 100).round(1)

        # ================================================================
        # CHART 1: Horizontal grouped bar — Attack Flows + Mean Risk Score
        # ================================================================
        st.markdown("#### 📊 Chart 1 — Top 20 Ports: Attack Volume vs Risk Confidence")
        st.caption(
            "**Bar length** = number of PortScan flows to that port (attack volume). "
            "**Colour** = Mean Risk Score (darker red = higher confidence). "
            "Hover to see the service name, port category, and all rule contributions. "
            "Ports are sorted by attack volume — the longest bar is the most frequently targeted port."
        )

        top20_disp = top20_ports.copy()
        top20_disp["Port Label"] = top20_disp.apply(
            lambda r: f"Port {int(r['Destination Port'])} ({SERVICE_MAP.get(int(r['Destination Port']), r['Port_Category'][:3])})",
            axis=1
        )
        top20_disp = top20_disp.sort_values("Attack_Flows", ascending=True)  # ascending for horizontal

        fig_port_main = px.bar(
            top20_disp,
            x="Attack_Flows",
            y="Port Label",
            orientation="h",
            color="Mean_Risk_Score",
            color_continuous_scale="Reds",
            color_continuous_midpoint=90,
            range_color=[70, 100],
            title="Top 20 Most-Attacked Ports — Attack Volume & Risk Confidence",
            labels={
                "Attack_Flows":   "PortScan Attack Flows (count)",
                "Port Label":     "Destination Port",
                "Mean_Risk_Score":"Mean Risk Score /100",
            },
            hover_data={
                "Port Label":       True,
                "Attack_Flows":     True,
                "Mean_Risk_Score":  True,
                "Min_Risk_Score":   True,
                "Max_Risk_Score":   True,
                "Port_Category":    True,
            },
        )
        fig_port_main.update_layout(
            height=560,
            yaxis=dict(tickfont=dict(size=11)),
            coloraxis_colorbar=dict(title="Mean Risk Score"),
        )
        st.plotly_chart(fig_port_main, use_container_width=True)

        # Dynamic per-port insight rows
        top_p1 = top20_ports.iloc[0]
        top_p2 = top20_ports.iloc[1] if len(top20_ports) > 1 else top_p1
        top_p3 = top20_ports.iloc[2] if len(top20_ports) > 2 else top_p2

        # Identify the lower-confidence outlier (if any port < 95 mean risk)
        lower_conf = top20_ports[top20_ports["Mean_Risk_Score"] < 95]
        lower_conf_note = ""
        if len(lower_conf) > 0:
            lc = lower_conf.iloc[0]
            lc_svc = SERVICE_MAP.get(int(lc["Destination Port"]), f"Port {int(lc['Destination Port'])}")
            lower_conf_note = (
                f"\n- ⚠️ **Port {int(lc['Destination Port'])} ({lc_svc})** has a lower mean Risk Score "
                f"of **{lc['Mean_Risk_Score']:.1f}/100** — indicating the scanner sent larger or longer probes "
                "to this port (e.g. HTTP banner-grabbing), making detection slightly less certain under pure statistical rules."
            )

        p1_svc = SERVICE_MAP.get(int(top_p1["Destination Port"]), f"Port {int(top_p1['Destination Port'])}")
        p2_svc = SERVICE_MAP.get(int(top_p2["Destination Port"]), f"Port {int(top_p2['Destination Port'])}")
        p3_svc = SERVICE_MAP.get(int(top_p3["Destination Port"]), f"Port {int(top_p3['Destination Port'])}")

        st.success(
            f"**📋 Conclusion — Attack Volume & Risk Confidence:**\n\n"
            f"- 🥇 **Port {int(top_p1['Destination Port'])} ({p1_svc})**: "
            f"{int(top_p1['Attack_Flows'])} flows | Mean Risk {top_p1['Mean_Risk_Score']:.1f}/100 | "
            f"Range: {int(top_p1['Min_Risk_Score'])}–{int(top_p1['Max_Risk_Score'])}\n"
            f"- 🥈 **Port {int(top_p2['Destination Port'])} ({p2_svc})**: "
            f"{int(top_p2['Attack_Flows'])} flows | Mean Risk {top_p2['Mean_Risk_Score']:.1f}/100\n"
            f"- 🥉 **Port {int(top_p3['Destination Port'])} ({p3_svc})**: "
            f"{int(top_p3['Attack_Flows'])} flows | Mean Risk {top_p3['Mean_Risk_Score']:.1f}/100"
            + lower_conf_note
            + f"\n\n**Attack spread:** The scanner targeted **{total_uniq_ports:,} unique ports** in total. "
            f"The top 20 account for only **{top20_pct:.1f}% of all attack flows** — confirming this is a "
            "**horizontal wide-sweep PortScan** (scanning many ports on one or few hosts) "
            "rather than a vertical deep-attack on specific services. "
            "This scan pattern is characteristic of automated tools like **nmap** (`-sS` SYN scan) or **masscan**."
        )

        st.markdown("---")

        # ================================================================
        # CHART 2: Port Category Breakdown — where do attacks concentrate?
        # ================================================================
        st.markdown("#### 📊 Chart 2 — Attack Distribution by Port Category")
        st.caption(
            "Ports are grouped into three IANA-defined categories: "
            "**Well-Known (0–1023)** — standard services (HTTP, SSH, FTP); "
            "**Registered (1024–49151)** — application services (databases, middleware); "
            "**Dynamic/Ephemeral (49152–65535)** — temporary client-side ports. "
            "This chart shows where the attack volume concentrates across categories."
        )

        fig_cat = px.bar(
            cat_summary.sort_values("Flows", ascending=False),
            x="Port_Category",
            y="Flows",
            color="Mean_Risk",
            color_continuous_scale="Oranges",
            range_color=[95, 100],
            text="Flow_%",
            title="PortScan Attack Flows by IANA Port Category",
            labels={
                "Port_Category": "Port Category",
                "Flows":         "Total Attack Flows",
                "Mean_Risk":     "Mean Risk Score",
                "Flow_%":        "% of Total Flows",
            },
            hover_data={"Ports": True, "Flow_%": True, "Mean_Risk": True},
        )
        fig_cat.update_traces(texttemplate="%{text:.1f}%", textposition="outside")
        fig_cat.update_layout(uniformtext_minsize=10, uniformtext_mode="hide")
        st.plotly_chart(fig_cat, use_container_width=True)

        wk_row  = cat_summary[cat_summary["Port_Category"] == "Well-Known (0–1023)"].iloc[0] \
                  if "Well-Known (0–1023)" in cat_summary["Port_Category"].values else None
        reg_row = cat_summary[cat_summary["Port_Category"] == "Registered (1024–49151)"].iloc[0] \
                  if "Registered (1024–49151)" in cat_summary["Port_Category"].values else None
        eph_row = cat_summary[cat_summary["Port_Category"] == "Dynamic/Ephemeral (49152–65535)"].iloc[0] \
                  if "Dynamic/Ephemeral (49152–65535)" in cat_summary["Port_Category"].values else None

        st.success(
            "**📋 Conclusion — Port Category Distribution:**\n\n"
            + (f"- **Well-Known ports (0–1023):** {int(wk_row['Ports'])} ports scanned, "
               f"{int(wk_row['Flows'])} attack flows ({wk_row['Flow_%']:.1f}% of total). "
               f"Mean Risk Score: {wk_row['Mean_Risk']:.1f}/100. "
               "Contains the highest-value services (HTTP, SSH, FTP, Telnet) — "
               "attackers scan these to identify exposed internet-facing services.\n"
               if wk_row is not None else "")
            + (f"- **Registered ports (1024–49151):** {int(reg_row['Ports'])} ports scanned, "
               f"{int(reg_row['Flows'])} attack flows ({reg_row['Flow_%']:.1f}% of total). "
               f"Mean Risk Score: {reg_row['Mean_Risk']:.1f}/100. "
               "Contains application services (databases, messaging, proxies) — "
               "the largest category by both port count and flow volume.\n"
               if reg_row is not None else "")
            + (f"- **Dynamic/Ephemeral ports (49152–65535):** {int(eph_row['Ports'])} ports scanned, "
               f"{int(eph_row['Flows'])} attack flows ({eph_row['Flow_%']:.1f}% of total). "
               f"Mean Risk Score: {eph_row['Mean_Risk']:.1f}/100. "
               "These are temporary client ports — scanning them confirms the attacker "
               "performed a full-range sweep rather than targeting specific known services.\n"
               if eph_row is not None else "")
            + "\n**Technical interpretation:** The dominance of Registered ports shows the scanner "
            "performed a **systematic full-port sweep**. The high mean Risk Scores across all "
            "categories (≥99/100) confirm the statistical engine detects attacks uniformly "
            "regardless of which port is targeted — the scan behaviour, not the port number, "
            "is what drives the score."
        )

        st.markdown("---")

        # ================================================================
        # Technical Detail Table
        # ================================================================
        st.markdown("#### 📋 Top 20 Ports — Full Technical Feature Profile")
        st.caption(
            "Each row is one destination port. Columns show technical network features averaged "
            "across all PortScan flows to that port. "
            "**Rule scores (0–20 each):** R1 = Flow Duration | R2 = SYN/RST Ratio | "
            "R3 = Bytes/Packet | R4 = Pkt Rate Asymmetry | R5 = Short Flow Flag. "
            "Use this table to understand *how* each port was attacked, not just *that* it was attacked."
        )

        display_cols = ["Destination Port", "Service", "Port_Category", "Attack_Flows",
                        "Mean_Risk_Score", "PVI"]
        for rc in ["Mean_Score_Rule1","Mean_Score_Rule2","Mean_Score_Rule3","Mean_Score_Rule4","Mean_Score_Rule5"]:
            if rc in top20_ports.columns:
                display_cols.append(rc)
        for fc in ["Mean_Flow_Duration","Mean_Bytes_Per_Packet","Mean_Pkt_Rate_Asymmetry","Mean_SYN_RST_Ratio"]:
            if fc in top20_ports.columns:
                display_cols.append(fc)

        display_cols = [c for c in display_cols if c in top20_ports.columns]
        tbl = top20_ports[display_cols].copy()
        tbl["Destination Port"] = tbl["Destination Port"].astype(int)

        # Round numeric columns
        for col in tbl.select_dtypes(include="number").columns:
            tbl[col] = tbl[col].round(2)

        col_cfg = {
            "Destination Port": st.column_config.NumberColumn("Port",      format="%d"),
            "Service":          st.column_config.TextColumn("Service"),
            "Port_Category":    st.column_config.TextColumn("Category"),
            "Attack_Flows":     st.column_config.NumberColumn("Attack Flows", format="%d"),
            "Mean_Risk_Score":  st.column_config.NumberColumn("Mean Risk /100",   format="%.1f"),
            "PVI":              st.column_config.NumberColumn("PVI",              format="%.0f"),
        }
        st.dataframe(tbl, use_container_width=True, column_config=col_cfg)

        # Compute dynamic technical observations from the table
        rule1_col = "Mean_Score_Rule1" if "Mean_Score_Rule1" in top20_ports.columns else None
        rule3_col = "Mean_Score_Rule3" if "Mean_Score_Rule3" in top20_ports.columns else None
        bpp_col   = "Mean_Bytes_Per_Packet" if "Mean_Bytes_Per_Packet" in top20_ports.columns else None

        obs_lines = []
        if rule1_col:
            low_r1 = top20_ports.nsmallest(1, rule1_col).iloc[0]
            lr1_svc = SERVICE_MAP.get(int(low_r1["Destination Port"]), f"Port {int(low_r1['Destination Port'])}")
            obs_lines.append(
                f"- **Lowest Rule 1 score (Flow Duration):** Port {int(low_r1['Destination Port'])} ({lr1_svc}) "
                f"= {low_r1[rule1_col]:.1f}/20. This port received longer-duration scan flows than typical "
                "— the scanner may have waited for a banner response (application-layer probing)."
            )
        if rule3_col and bpp_col:
            low_r3 = top20_ports.nsmallest(1, rule3_col).iloc[0]
            lr3_svc = SERVICE_MAP.get(int(low_r3["Destination Port"]), f"Port {int(low_r3['Destination Port'])}")
            avg_bpp = top20_ports[bpp_col].mean()
            obs_lines.append(
                f"- **Probe size (Bytes/Packet):** Average across top 20 ports = {avg_bpp:.2f} bytes/packet. "
                f"Port {int(low_r3['Destination Port'])} ({lr3_svc}) received the largest probes "
                f"({low_r3[rule3_col]:.1f}/20 on Rule 3) — still well below normal traffic levels."
            )
        obs_lines.append(
            f"- **Port Vulnerability Index (PVI):** PVI = Attack Flows × Mean Risk Score. "
            f"Port {int(top_p1['Destination Port'])} ({p1_svc}) has the highest PVI of "
            f"{int(top20_ports.iloc[0]['PVI']):,} — meaning both frequency and confidence are highest here."
        )
        obs_lines.append(
            f"- **Rule 2 (SYN/RST Ratio):** Scores 20/20 for virtually every port — "
            "the SYN handshake initiation followed by RST teardown is the universal fingerprint of a SYN scan. "
            "No legitimate application generates this pattern at scale."
        )

        st.success(
            "**📋 Technical Profile Conclusion:**\n\n"
            + "\n".join(obs_lines)
            + f"\n\n**Security action summary:**\n"
            f"- Ports with **Rule 1 score < 20**: investigate for application-layer enumeration (banner grabbing).\n"
            f"- All ports with **Rule 2 = 20/20**: these received confirmed TCP SYN scans — block and alert.\n"
            f"- Ports with **Rule 5 = 20/20**: sub-millisecond flows — automated high-speed scanner confirmed.\n"
            f"- Use the **PVI column** to rank hardening priority: highest PVI = highest combined attack intensity."
        )

    st.markdown("---")

    # Per-flow drill-down
    st.subheader("Top 100 Highest-Scoring Flows (Drill-Down)")
    st.caption(
        "🔬 **Drill-down table:** Each row = one network flow, sorted by Risk Score (highest first). "
        "The **Score_Rule1–5** columns show the exact contribution from each rule (0–20 pts each). "
        "Add up Rule 1 + Rule 2 + Rule 3 + Rule 4 + Rule 5 = Risk Score. "
        "Rule 1 = Flow Duration | Rule 2 = SYN/RST Ratio | Rule 3 = Bytes/Packet | "
        "Rule 4 = Packet Rate Asymmetry | Rule 5 = Short Flow Flag."
    )
    drill_cols = ["Destination Port", "Flow Duration", "Risk_Score", "Risk_Level",
                  "Score_Rule1", "Score_Rule2", "Score_Rule3", "Score_Rule4", "Score_Rule5"]
    available_cols = [c for c in drill_cols if c in scored.columns]
    top100 = scored.nlargest(100, "Risk_Score")[available_cols]
    st.dataframe(top100.reset_index(drop=True), use_container_width=True)

    rule_cols = [c for c in ["Score_Rule1","Score_Rule2","Score_Rule3","Score_Rule4","Score_Rule5"] if c in top100.columns]
    if rule_cols:
        rule_means   = top100[rule_cols].mean()
        rule_full_20 = {c for c in rule_cols if rule_means[c] >= 19.5}  # rules averaging full 20/20
        rule_names   = {
            "Score_Rule1": "Rule 1 — Flow Duration (very short flows)",
            "Score_Rule2": "Rule 2 — SYN/RST Ratio (scan handshake pattern)",
            "Score_Rule3": "Rule 3 — Bytes Per Packet (tiny probe packets)",
            "Score_Rule4": "Rule 4 — Packet Rate Asymmetry (sending without receiving)",
            "Score_Rule5": "Rule 5 — Short Flow Flag (flows under 1ms)",
        }
        full_20_names = [rule_names[c] for c in sorted(rule_full_20)]
        label_counts  = top100["Label"].value_counts().to_dict() if "Label" in top100.columns else {}
        ps_in_top100  = label_counts.get("PortScan", 0)
        bn_in_top100  = label_counts.get("BENIGN", 0)

        st.success(
            f"**📋 Conclusion — Top 100 Drill-Down:**\n\n"
            f"**Label breakdown:** {ps_in_top100} PortScan flows, {bn_in_top100} BENIGN flows in the top 100.\n\n"
            f"**Rule contributions (mean pts/20):**\n"
            + "\n".join(
                f"- {rule_names[c]}: **{rule_means[c]:.1f}/20** "
                + ("← *fires at full strength on nearly every flow*" if rule_means[c] >= 19.5 else
                   "← *fires strongly but not universally*"          if rule_means[c] >= 15   else
                   "← *partial contribution*")
                for c in rule_cols
            )
            + f"\n\n**Rules firing at full strength (20/20) on almost every top-100 flow:** "
            + (", ".join(full_20_names) if full_20_names else "None")
            + f"\n\n**What this tells us:** The top-100 flows are characterised by ALL 5 rules firing "
            "simultaneously — these are textbook PortScan flows matching every statistical signature: "
            "extremely short duration, high SYN/RST ratio, near-zero payload, asymmetric packet rates, "
            "and sub-millisecond duration. "
            f"The {bn_in_top100} BENIGN flows in this table scored high because "
            "their Rule 2 and Rule 4 values mimic attack patterns — they should be reviewed manually."
        )


# ===========================================================================
# PAGE 5 — Threat Intelligence
# ===========================================================================
elif page == "🛡️ Threat Intelligence":
    st.title("Threat Intelligence")
    st.caption(
        "Aggregated intelligence from all analysis phases — packaged as a SOC briefing. "
        "This page answers: *which ports are under attack, when did it happen, and how severe is it?*"
    )

    # SOC Report
    st.markdown(
        "📄 **SOC Briefing Report** — A structured threat intelligence summary suitable for "
        "a Security Operations Centre team. It combines the KPIs, top-risk ports, attack density "
        "findings, and statistical observations into a single readable document."
    )
    with st.expander("📄 Open SOC Briefing Report", expanded=False):
        soc_text = load_soc_report()
        st.markdown(soc_text)

    st.markdown("---")

    # -----------------------------------------------------------------------
    # Port Vulnerability Index — Top 20 (Technical Deep-Dive)
    # -----------------------------------------------------------------------
    st.subheader("🎯 Port Vulnerability Index (PVI) — Top 20 Ports")
    st.markdown(
        "**PVI Formula:** `PVI = Attack Flow Count × Mean Risk Score`\n\n"
        "PVI combines **frequency** (how many times a port was attacked) with **confidence** "
        "(how certain the risk engine is about each attack). "
        "A port attacked 10 times at 100/100 confidence scores the same PVI as a port attacked "
        "20 times at 50/100 — but the first is a more reliable threat signal. "
        "The columns below provide the technical evidence behind each score."
    )

    pvi_df = load_port_vulnerability_index()

    # Service name lookup
    SERVICE_MAP_TI = {
        20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
        53: "DNS", 80: "HTTP", 110: "POP3", 111: "RPC", 135: "MS-RPC",
        139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP",
        443: "HTTPS", 445: "SMB", 512: "rexec", 513: "rlogin",
        514: "rsh", 515: "LPD", 587: "SMTP-S", 631: "IPP",
        720: "unknown-720", 993: "IMAPS", 995: "POP3S",
        1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5900: "VNC",
        6667: "IRC", 8080: "HTTP-alt", 9898: "unknown-9898",
    }

    def _port_cat(p):
        if p <= 1023:    return "Well-Known"
        elif p <= 49151: return "Registered"
        else:            return "Ephemeral"

    def _scan_type(dur_us, bpp):
        """Classify the scan behaviour from flow duration and bytes/packet."""
        if dur_us > 100_000 and bpp > 50:
            return "App-layer probe (banner grab)"
        elif dur_us > 1_000 and bpp > 5:
            return "Extended SYN + response wait"
        else:
            return "Pure SYN scan (sub-ms)"

    top20_pvi = pvi_df.nlargest(20, "Port_Vulnerability_Index").copy()
    top20_pvi["Service"]    = top20_pvi["Destination Port"].apply(
        lambda p: SERVICE_MAP_TI.get(int(p), f"Port {int(p)}")
    )
    top20_pvi["Category"]   = top20_pvi["Destination Port"].apply(_port_cat)
    top20_pvi["Scan_Type"]  = top20_pvi.apply(
        lambda r: _scan_type(r["mean_flow_duration"], r.get("mean_bpp", 2)), axis=1
    )
    top20_pvi["Port_Label"] = top20_pvi.apply(
        lambda r: f"{int(r['Destination Port'])} — {SERVICE_MAP_TI.get(int(r['Destination Port']), _port_cat(int(r['Destination Port'])))}",
        axis=1
    )

    total_pvi_sum   = pvi_df["Port_Vulnerability_Index"].sum()
    top5_pvi_sum    = top20_pvi.head(5)["Port_Vulnerability_Index"].sum()
    top10_pvi_sum   = top20_pvi.head(10)["Port_Vulnerability_Index"].sum()
    top20_pvi_sum   = top20_pvi["Port_Vulnerability_Index"].sum()
    top5_pct        = top5_pvi_sum  / total_pvi_sum * 100
    top20_pct       = top20_pvi_sum / total_pvi_sum * 100
    total_ports_pvi = len(pvi_df)

    # Sort ascending for horizontal bar (longest bar at top)
    plot_df = top20_pvi.sort_values("Port_Vulnerability_Index", ascending=True).copy()

    # ---- CHART: Horizontal bar with dual encoding (length=PVI, colour=mean_risk_score)
    st.caption(
        "**Bar length** = Port Vulnerability Index (PVI). "
        "**Bar colour** = Mean Risk Score of attack flows to that port "
        "(dark red = high confidence detection, lighter = probe behaviour differs from pure SYN scan). "
        "Hover to see flow duration, attack count, and scan type classification."
    )

    fig_pvi = px.bar(
        plot_df,
        x="Port_Vulnerability_Index",
        y="Port_Label",
        orientation="h",
        color="mean_risk_score",
        color_continuous_scale="RdYlGn_r",
        range_color=[70, 100],
        title="Top 20 Ports — Port Vulnerability Index (PVI) with Risk Confidence Encoding",
        labels={
            "Port_Vulnerability_Index": "PVI  (Attack Flows × Mean Risk Score)",
            "Port_Label":               "Destination Port",
            "mean_risk_score":          "Mean Risk Score /100",
        },
        hover_data={
            "Port_Label":              True,
            "attack_count":            True,
            "mean_risk_score":         True,
            "mean_flow_duration":      True,
            "Port_Vulnerability_Index":True,
            "Service":                 True,
            "Category":                True,
        },
    )
    fig_pvi.update_layout(
        height=580,
        yaxis=dict(tickfont=dict(size=11)),
        coloraxis_colorbar=dict(
            title="Mean Risk Score",
            tickvals=[70, 80, 90, 100],
            ticktext=["70 — lower conf.", "80", "90", "100 — max conf."],
        ),
        xaxis_title="PVI  (Attack Flows × Mean Risk Score)",
    )
    # Annotate each bar with the scan type classification
    for _, row in plot_df.iterrows():
        fig_pvi.add_annotation(
            x=row["Port_Vulnerability_Index"] + 15,
            y=row["Port_Label"],
            text=row["Scan_Type"],
            showarrow=False,
            font=dict(size=9, color="#555"),
            xanchor="left",
        )
    st.plotly_chart(fig_pvi, use_container_width=True)

    # ---- Dynamic technical conclusions
    r1 = top20_pvi.iloc[0]
    r2 = top20_pvi.iloc[1] if len(top20_pvi) > 1 else r1

    # Identify the outlier (port with risk score < 95 — different scan behaviour)
    outliers = top20_pvi[top20_pvi["mean_risk_score"] < 95]
    typical  = top20_pvi[top20_pvi["mean_risk_score"] >= 99]

    outlier_lines = []
    for _, o in outliers.iterrows():
        svc = SERVICE_MAP_TI.get(int(o["Destination Port"]), f"Port {int(o['Destination Port'])}")
        dur_ms = o["mean_flow_duration"] / 1000
        scan_t = _scan_type(o["mean_flow_duration"], o.get("mean_bpp", 2))
        outlier_lines.append(
            f"- ⚠️ **Port {int(o['Destination Port'])} ({svc})** — "
            f"PVI: {o['Port_Vulnerability_Index']:,.0f} | "
            f"Mean Risk: {o['mean_risk_score']:.1f}/100 | "
            f"Mean Flow Duration: {dur_ms:,.2f} ms | "
            f"Scan classification: **{scan_t}**. "
            f"The lower risk score and much longer flow duration indicate the scanner "
            f"established a full TCP connection and waited for a service response banner — "
            f"this is application-layer reconnaissance, not just port discovery."
        )

    typical_dur_avg = typical["mean_flow_duration"].mean() if len(typical) > 0 else 0
    r1_svc = SERVICE_MAP_TI.get(int(r1["Destination Port"]), f"Port {int(r1['Destination Port'])}")
    r2_svc = SERVICE_MAP_TI.get(int(r2["Destination Port"]), f"Port {int(r2['Destination Port'])}")

    st.success(
        f"**📋 Technical Conclusion — Port Vulnerability Index:**\n\n"
        f"**🥇 Port {int(r1['Destination Port'])} ({r1_svc})** — "
        f"PVI: **{r1['Port_Vulnerability_Index']:,.0f}** | "
        f"Attack flows: {int(r1['attack_count'])} | "
        f"Mean Risk: {r1['mean_risk_score']:.1f}/100 | "
        f"Mean flow duration: {r1['mean_flow_duration']:,.0f} µs\n"
        f"**🥈 Port {int(r2['Destination Port'])} ({r2_svc})** — "
        f"PVI: **{r2['Port_Vulnerability_Index']:,.0f}** | "
        f"Attack flows: {int(r2['attack_count'])} | "
        f"Mean Risk: {r2['mean_risk_score']:.1f}/100 | "
        f"Mean flow duration: {r2['mean_flow_duration']:,.0f} µs\n\n"
        + ("**⚠️ Anomalous scan behaviour detected:**\n" + "\n".join(outlier_lines) + "\n\n"
           if outlier_lines else "")
        + f"**Typical SYN scan profile** (ports with Risk Score ≥ 99/100): "
        f"Mean flow duration ≈ {typical_dur_avg:.0f} µs — sub-millisecond TCP SYN probes "
        f"with no data payload, consistent with an automated high-speed scanner.\n\n"
        f"**PVI concentration analysis:**\n"
        f"- {total_ports_pvi:,} unique ports were scanned in total.\n"
        f"- Top 5 ports account for only **{top5_pct:.1f}%** of total PVI across all ports.\n"
        f"- Top 20 ports account for **{top20_pct:.1f}%** of total PVI.\n"
        f"- **Interpretation:** Attack risk is widely dispersed — this confirms a "
        f"**horizontal sweep scan** rather than a focused targeted attack. "
        f"No single port dominates the attack surface; the entire port range 0–65535 is at risk.\n\n"
        f"**Operational response priority (by scan type):**\n"
        f"- Ports classified as *App-layer probe* (e.g. Port 80 HTTP): "
        "Attacker completed TCP handshake and read service banners → "
        "**High priority: patch exposed services, disable version banners, enforce WAF rules.**\n"
        f"- Ports classified as *Pure SYN scan*: "
        "Attacker only checked if port is open → "
        "**Medium priority: close unused ports, enable SYN flood protection, monitor with IDS.**"
    )

    # ---- Supplementary technical table
    with st.expander("🔬 Top 20 PVI Ports — Full Technical Data Table"):
        st.caption(
            "Full technical attributes for each port: attack flow count, mean risk score, "
            "mean flow duration (µs), mean SYN/RST ratio, PVI, service name, category, and scan type. "
            "Sort by any column to explore the data."
        )
        tbl_pvi = top20_pvi[[
            "Destination Port", "Service", "Category", "attack_count",
            "mean_risk_score", "mean_flow_duration", "mean_SYN_RST_Ratio",
            "Port_Vulnerability_Index", "Scan_Type"
        ]].copy()
        tbl_pvi["Destination Port"]     = tbl_pvi["Destination Port"].astype(int)
        tbl_pvi["mean_flow_duration"]   = tbl_pvi["mean_flow_duration"].round(1)
        tbl_pvi["mean_risk_score"]      = tbl_pvi["mean_risk_score"].round(1)
        tbl_pvi["mean_SYN_RST_Ratio"]   = tbl_pvi["mean_SYN_RST_Ratio"].round(4)
        tbl_pvi["Port_Vulnerability_Index"] = tbl_pvi["Port_Vulnerability_Index"].astype(int)
        st.dataframe(
            tbl_pvi.reset_index(drop=True),
            use_container_width=True,
            column_config={
                "Destination Port":        st.column_config.NumberColumn("Port",             format="%d"),
                "Service":                 st.column_config.TextColumn("Service Name"),
                "Category":                st.column_config.TextColumn("Port Category"),
                "attack_count":            st.column_config.NumberColumn("Attack Flows",     format="%d"),
                "mean_risk_score":         st.column_config.NumberColumn("Mean Risk /100",   format="%.1f"),
                "mean_flow_duration":      st.column_config.NumberColumn("Mean Duration (µs)",format="%.1f"),
                "mean_SYN_RST_Ratio":      st.column_config.NumberColumn("SYN/RST Ratio",    format="%.4f"),
                "Port_Vulnerability_Index":st.column_config.NumberColumn("PVI",              format="%d"),
                "Scan_Type":               st.column_config.TextColumn("Scan Classification"),
            },
        )

    st.markdown("---")

    # -----------------------------------------------------------------------
    # Attack Density Timeline — Technical Analysis
    # -----------------------------------------------------------------------
    st.subheader("⏱️ Attack Density Timeline — Flow-Level Temporal Analysis")
    st.markdown(
        "The dataset rows are split into **100 equal sequence windows** (each window ≈ 100 flows). "
        "Since the CICIDS2017 capture is approximately time-ordered by capture sequence, "
        "these windows act as a **time proxy** — earlier windows = earlier in the capture session. "
        "Three views are shown:\n\n"
        "1. **Stacked area** — absolute flow volume per window (BENIGN + PortScan stacked)\n"
        "2. **Attack ratio line** — PortScan% per window (the clearest attack intensity signal)\n"
        "3. **Statistical summary** — computed uniformity metrics with interpretation"
    )

    scored = load_scored_dataset()
    scored = scored.reset_index(drop=True)
    scored["window"] = pd.cut(scored.index, bins=100, labels=False).astype(float)

    density = (
        scored.groupby(["window", "Label"])
        .size()
        .reset_index(name="Count")
    )
    pivot = density.pivot(index="window", columns="Label", values="Count").fillna(0).reset_index()
    pivot.columns.name = None
    if "PortScan" not in pivot.columns: pivot["PortScan"] = 0
    if "BENIGN"   not in pivot.columns: pivot["BENIGN"]   = 0
    pivot["Total"]    = pivot["PortScan"] + pivot["BENIGN"]
    pivot["PS_Ratio"] = (pivot["PortScan"] / pivot["Total"] * 100).round(1)
    pivot["Window"]   = pivot["window"].astype(int) + 1   # 1-based for display

    # Compute statistics
    ps_mean_w  = pivot["PortScan"].mean()
    ps_std_w   = pivot["PortScan"].std()
    bn_mean_w  = pivot["BENIGN"].mean()
    ps_ratio_mean = pivot["PS_Ratio"].mean()
    ps_ratio_std  = pivot["PS_Ratio"].std()
    ps_ratio_min  = pivot["PS_Ratio"].min()
    ps_ratio_max  = pivot["PS_Ratio"].max()
    peak_w     = int(pivot.loc[pivot["PortScan"].idxmax(), "Window"])
    trough_w   = int(pivot.loc[pivot["PortScan"].idxmin(), "Window"])
    peak_count = int(pivot["PortScan"].max())
    trough_cnt = int(pivot["PortScan"].min())
    total_windows = len(pivot)
    high_attack_w = int((pivot["PS_Ratio"] > 55).sum())
    low_attack_w  = int((pivot["PS_Ratio"] < 45).sum())
    uniformity = "highly uniform" if ps_std_w < 7 else "moderately variable" if ps_std_w < 15 else "highly variable (burst activity)"
    tool_inference = (
        "consistent with **automated wide-sweep scanner** (e.g. nmap `-sS`, masscan) "
        "— constant-rate mechanical probing, no human reaction time"
        if ps_std_w < 7
        else "consistent with **semi-automated or paced scanning** — rate varies, possible throttling or evasion"
        if ps_std_w < 15
        else "consistent with **burst/manual scanning** — attack waves interspersed with quiet periods"
    )

    # ---- CHART 1: Stacked Area — absolute flow volume
    import plotly.graph_objects as go

    st.markdown("##### 📊 View 1 — Stacked Flow Volume per Window")
    st.caption(
        "Each window = ~100 flows. Blue area = BENIGN (normal) flows. Red area = PortScan (attack) flows. "
        "Total bar height = total flows in that window. "
        "When the red area dominates, the attacker was more active than normal traffic in that period."
    )

    fig_stacked_area = go.Figure()
    fig_stacked_area.add_trace(go.Scatter(
        x=pivot["Window"], y=pivot["BENIGN"],
        mode="lines", name="BENIGN",
        line=dict(width=0.5, color="#3b82f6"),
        fill="tozeroy", fillcolor="rgba(59,130,246,0.35)",
        hovertemplate="Window %{x}<br>BENIGN: %{y} flows<extra></extra>",
    ))
    fig_stacked_area.add_trace(go.Scatter(
        x=pivot["Window"], y=pivot["Total"],
        mode="lines", name="PortScan",
        line=dict(width=0.5, color="#ef4444"),
        fill="tonexty", fillcolor="rgba(239,68,68,0.45)",
        hovertemplate="Window %{x}<br>PortScan: %{customdata} flows<extra></extra>",
        customdata=pivot["PortScan"],
    ))
    # Annotate peak and trough
    fig_stacked_area.add_annotation(
        x=peak_w, y=float(pivot.loc[pivot["Window"]==peak_w, "Total"].values[0]),
        text=f"Peak: {peak_count} PS flows",
        showarrow=True, arrowhead=2, arrowcolor="#ef4444",
        font=dict(size=10, color="#b91c1c"), bgcolor="rgba(255,255,255,0.8)",
        ay=-30,
    )
    fig_stacked_area.add_annotation(
        x=trough_w, y=float(pivot.loc[pivot["Window"]==trough_w, "Total"].values[0]),
        text=f"Min: {trough_cnt} PS flows",
        showarrow=True, arrowhead=2, arrowcolor="#6b7280",
        font=dict(size=10, color="#374151"), bgcolor="rgba(255,255,255,0.8)",
        ay=30,
    )
    fig_stacked_area.update_layout(
        title="Stacked Flow Volume — BENIGN vs PortScan per Sequence Window",
        xaxis_title="Sequence Window (1 = earliest capture, 100 = latest)",
        yaxis_title="Flow Count per Window",
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
        hovermode="x unified",
        height=360,
    )
    st.plotly_chart(fig_stacked_area, use_container_width=True)

    # ---- CHART 2: Attack Ratio line with reference bands
    st.markdown("##### 📊 View 2 — PortScan Attack Ratio (%) per Window")
    st.caption(
        "This line shows what **percentage of flows in each window were attacks**. "
        "50% = equal BENIGN and PortScan. Above 50% = attack-dominated window. Below 50% = BENIGN-dominated. "
        "Flat line near 50% = perfectly interleaved dataset (balanced capture). "
        "Reference bands: 🟢 green zone (40–60%) = balanced | 🟡 yellow (60–75%) = attack-heavy | 🔴 red (>75%) = attack surge."
    )

    fig_ratio = go.Figure()
    # Reference bands
    fig_ratio.add_hrect(y0=40, y1=60, fillcolor="rgba(34,197,94,0.10)", line_width=0, annotation_text="Balanced zone (40–60%)", annotation_position="top left")
    fig_ratio.add_hrect(y0=60, y1=75, fillcolor="rgba(234,179,8,0.10)",  line_width=0, annotation_text="Attack-heavy (60–75%)",  annotation_position="top left")
    fig_ratio.add_hrect(y0=75, y1=100, fillcolor="rgba(239,68,68,0.10)", line_width=0, annotation_text="Attack surge (>75%)",    annotation_position="top left")
    # 50% reference line
    fig_ratio.add_hline(y=50, line_dash="dash", line_color="#9ca3af", line_width=1, annotation_text="50% baseline")
    # Mean ratio line
    fig_ratio.add_hline(y=ps_ratio_mean, line_dash="dot", line_color="#f97316", line_width=1.5,
                        annotation_text=f"Mean {ps_ratio_mean:.1f}%", annotation_position="bottom right")
    # Ratio line
    fig_ratio.add_trace(go.Scatter(
        x=pivot["Window"], y=pivot["PS_Ratio"],
        mode="lines+markers",
        name="PortScan %",
        line=dict(color="#ef4444", width=1.8),
        marker=dict(size=3, color="#ef4444"),
        hovertemplate="Window %{x}<br>PortScan: %{y:.1f}% of flows<extra></extra>",
    ))
    # Annotate peak ratio window
    peak_ratio_w = int(pivot.loc[pivot["PS_Ratio"].idxmax(), "Window"])
    peak_ratio_v = float(pivot["PS_Ratio"].max())
    trough_ratio_w = int(pivot.loc[pivot["PS_Ratio"].idxmin(), "Window"])
    trough_ratio_v = float(pivot["PS_Ratio"].min())
    fig_ratio.add_annotation(x=peak_ratio_w, y=peak_ratio_v,
        text=f"Max {peak_ratio_v:.0f}%", showarrow=True, arrowhead=2,
        font=dict(size=10, color="#b91c1c"), bgcolor="rgba(255,255,255,0.85)", ay=-25)
    fig_ratio.add_annotation(x=trough_ratio_w, y=trough_ratio_v,
        text=f"Min {trough_ratio_v:.0f}%", showarrow=True, arrowhead=2,
        font=dict(size=10, color="#1d4ed8"), bgcolor="rgba(255,255,255,0.85)", ay=25)
    fig_ratio.update_layout(
        title="PortScan Attack Ratio (%) per Sequence Window",
        xaxis_title="Sequence Window (1–100)",
        yaxis_title="PortScan % of Total Flows",
        yaxis=dict(range=[0, 100], ticksuffix="%"),
        height=360,
        hovermode="x unified",
    )
    st.plotly_chart(fig_ratio, use_container_width=True)

    # ---- Statistical summary panel
    st.markdown("##### 📊 View 3 — Statistical Uniformity Metrics")
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Mean PS Flows/Window",   f"{ps_mean_w:.1f}",        help="Average PortScan flows per window")
    m2.metric("Std Dev (PS flows)",     f"{ps_std_w:.2f}",         help="Low = uniform rate; High = burst activity")
    m3.metric("Mean Attack Ratio",      f"{ps_ratio_mean:.1f}%",   help="Average % of flows that were attacks")
    m4.metric("Attack Ratio Range",     f"{ps_ratio_min:.0f}–{ps_ratio_max:.0f}%", help="Min to Max attack % across all windows")

    st.caption(
        f"📐 **How to read these metrics:** Std Dev of {ps_std_w:.2f} flows/window means the attack rate "
        f"varied by only ±{ps_std_w:.1f} flows on average — a very tight band. "
        f"The attack ratio never exceeded {ps_ratio_max:.0f}% or dropped below {ps_ratio_min:.0f}% "
        f"in any window, confirming the attack was present throughout the entire capture."
    )

    # Dynamic technical conclusion
    st.success(
        f"**📋 Technical Conclusion — Attack Density Timeline:**\n\n"
        f"**Pattern classification: {uniformity.upper()}**\n\n"
        f"- **Flow volume:** PortScan averaged **{ps_mean_w:.1f} flows/window** (std = {ps_std_w:.2f}). "
        f"Range: {trough_cnt}–{peak_count} flows/window across {total_windows} windows.\n"
        f"- **Peak activity:** Window {peak_w} — {peak_count} PortScan flows "
        f"({peak_ratio_v:.0f}% of that window's traffic).\n"
        f"- **Minimum activity:** Window {trough_w} — {trough_cnt} PortScan flows "
        f"({trough_ratio_v:.0f}% of that window's traffic).\n"
        f"- **Windows in balanced zone (40–60%):** {total_windows - high_attack_w - low_attack_w} out of {total_windows}.\n"
        f"- **Windows with elevated attack ratio (>55%):** {high_attack_w}.\n\n"
        f"**Scanner behaviour inference:** This pattern is {tool_inference}.\n\n"
        f"**Technical explanation of the interleaved pattern:** The attack ratio fluctuates around exactly "
        f"50% throughout the entire capture ({ps_ratio_mean:.1f}% mean, ±{ps_ratio_std:.1f}%). "
        "This is a characteristic of the **CICIDS2017 dataset construction** — the dataset was deliberately "
        "balanced by interleaving BENIGN and PortScan flows at an approximately equal rate. "
        "In a real-world capture, you would expect the attack ratio to be much lower during normal periods "
        "and spike sharply during active scan windows. "
        "The near-constant 50% ratio here confirms the data was **pre-balanced for research purposes**, "
        "not a raw production network capture.\n\n"
        f"**Operational insight:** Even in this balanced research dataset, the PortScan flows are "
        "**uniformly distributed across the entire capture period** — there are no quiet gaps between "
        "attack bursts. This confirms the scan was **continuous and automated**, running throughout the "
        "entire Friday afternoon session without pause."
    )

    st.markdown("---")

    # Threat summary table
    st.subheader("Threat Summary — Top 20 Ports by PVI")
    st.caption(
        "📋 **Table story:** Each row represents one destination port. "
        "Columns show total flows, how many were PortScan attacks, the attack rate (%), "
        "mean Risk Score, PVI score, and assigned risk level. "
        "Sort by `attack_rate_pct` to find ports where *almost every flow* was an attack. "
        "Sort by `Port_Vulnerability_Index` to find the highest-impact targets."
    )
    ts_df = load_threat_summary()
    top20_ts = ts_df.nlargest(20, "Port_Vulnerability_Index")
    st.dataframe(top20_ts.reset_index(drop=True), use_container_width=True)
    if len(top20_ts) > 0:
        top_ts_port = top20_ts.iloc[0]
        avg_attack_rate = top20_ts["attack_rate_pct"].mean() if "attack_rate_pct" in top20_ts.columns else 0
        st.success(
            f"**📋 Result:** Among the top 20 most-targeted ports:\n\n"
            f"- The **#1 target** is Port **{int(top_ts_port['Destination Port'])}** with a PVI of "
            f"**{top_ts_port['Port_Vulnerability_Index']:,.0f}**.\n"
            f"- Average attack rate across these 20 ports: **{avg_attack_rate:.1f}%** of all flows to these ports were attacks.\n\n"
            "**What this means:** These 20 ports absorb the majority of attack traffic. "
            "If you apply firewall rules or alerting on just these ports, you will catch the bulk of PortScan activity. "
            "Ports with 100% attack rate had **no legitimate traffic** — they are unused services that should be closed."
        )


# ===========================================================================
# PAGE 6 — Future Risk Projection
# ===========================================================================
elif page == "🔮 Future Risk Projection":
    st.title("Future Attack Risk Projection")
    st.caption(
        "Using historical attack patterns, this page projects which ports are most likely to be "
        "targeted in future PortScan attacks — based on the Port Vulnerability Index (PVI)."
    )

    st.warning(
        "⚠️ **Advisory notice:** This projection is derived from statistical patterns in a single-day "
        "network capture (CICIDS2017 Friday PM). Scores are indicative — not predictive certainties. "
        "Always apply human analyst judgement before acting on these findings."
    )

    st.markdown("---")

    # -----------------------------------------------------------------------
    # Top 30 Ports — Future Attack Risk Projection
    # -----------------------------------------------------------------------
    st.subheader("🔮 Top 30 Ports — Future Attack Risk Ranking")
    st.markdown(
        "**How to read this projection:**  \n"
        "The **Port Vulnerability Index (PVI)** combines two signals into one score: "
        "`PVI = Attack Flow Count × Mean Risk Score`.  \n"
        "Ports with a higher PVI were attacked **more often** AND with **greater statistical confidence** — "
        "making them the most likely targets in future PortScan campaigns on similar networks.  \n"
        "Three tiers are defined from the actual data distribution:"
    )
    t1, t2, t3 = st.columns(3)
    t1.info("🔴 **Tier 1 — Critical** (PVI > 1,500)\nProven high-value targets. Received application-layer probes. Immediate hardening required.")
    t2.warning("🟠 **Tier 2 — High** (PVI 1,000–1,500)\nFrequently scanned with pure SYN probes. Priority monitoring.")
    t3.success("🟢 **Tier 3 — Elevated** (PVI 500–1,000)\nConsistent scanning detected. Standard hardening applies.")

    pvi_df = load_port_vulnerability_index()

    # Service map
    SVC = {20:'FTP-data',21:'FTP',22:'SSH',23:'Telnet',25:'SMTP',53:'DNS',
           80:'HTTP',110:'POP3',111:'RPC',135:'MS-RPC',139:'NetBIOS',
           143:'IMAP',161:'SNMP',389:'LDAP',443:'HTTPS',445:'SMB',
           512:'rexec',513:'rlogin',514:'rsh',515:'LPD',587:'SMTP-S',
           631:'IPP',993:'IMAPS',995:'POP3S',1433:'MSSQL',3306:'MySQL',
           3389:'RDP',5900:'VNC',6667:'IRC',8080:'HTTP-alt'}

    def _svc(p):  return SVC.get(int(p), f"Port-{int(p)}")
    def _cat(p):
        return "Well-Known (0–1023)" if p<=1023 else ("Registered (1024–49151)" if p<=49151 else "Ephemeral (≥49152)")
    def _tier(pvi):
        return "🔴 Critical" if pvi > 1500 else ("🟠 High" if pvi >= 1000 else "🟢 Elevated")
    def _scan_cls(dur):
        return "App-layer probe" if dur > 100_000 else ("Extended SYN" if dur > 1_000 else "Pure SYN scan")

    top30 = pvi_df.nlargest(30, "Port_Vulnerability_Index").copy()
    # Secondary sort: within tied PVI, sort by attack_count desc then mean_risk_score desc
    top30 = top30.sort_values(
        ["Port_Vulnerability_Index", "attack_count", "mean_risk_score"],
        ascending=[False, False, False]
    ).reset_index(drop=True)
    top30["Rank"]       = range(1, 31)
    top30["Service"]    = top30["Destination Port"].apply(_svc)
    top30["Category"]   = top30["Destination Port"].apply(_cat)
    top30["Tier"]       = top30["Port_Vulnerability_Index"].apply(_tier)
    top30["Scan_Type"]  = top30["mean_flow_duration"].apply(_scan_cls)
    top30["Port_Label"] = top30.apply(
        lambda r: f"#{int(r['Rank'])}  {int(r['Destination Port'])} ({r['Service']})",
        axis=1
    )

    total_pvi    = pvi_df["Port_Vulnerability_Index"].sum()
    top30_sum    = top30["Port_Vulnerability_Index"].sum()
    top10_sum    = top30.head(10)["Port_Vulnerability_Index"].sum()
    top30_pct    = round(top30_sum / total_pvi * 100, 1)
    top10_pct    = round(top10_sum / total_pvi * 100, 1)
    total_ports  = len(pvi_df)
    tier1_ports  = top30[top30["Port_Vulnerability_Index"] > 1500]
    tier2_ports  = top30[(top30["Port_Vulnerability_Index"] >= 1000) & (top30["Port_Vulnerability_Index"] <= 1500)]
    tier3_ports  = top30[top30["Port_Vulnerability_Index"] < 1000]

    # Colour map per tier
    tier_colours = {"🔴 Critical": "#dc2626", "🟠 High": "#ea580c", "🟢 Elevated": "#16a34a"}
    top30["Bar_Colour"] = top30["Tier"].map(tier_colours)

    # Sort ascending for horizontal chart (highest at top)
    plot30 = top30.sort_values("Port_Vulnerability_Index", ascending=True).copy()

    import plotly.graph_objects as go

    # ---- Build figure with one trace per tier (for a clean legend)
    fig30 = go.Figure()
    for tier_name, tier_col in [("🔴 Critical", "#dc2626"), ("🟠 High", "#ea580c"), ("🟢 Elevated", "#16a34a")]:
        sub = plot30[plot30["Tier"] == tier_name]
        if len(sub) == 0:
            continue
        fig30.add_trace(go.Bar(
            x=sub["Port_Vulnerability_Index"],
            y=sub["Port_Label"],
            orientation="h",
            name=tier_name,
            marker_color=tier_col,
            marker_line_color="white",
            marker_line_width=0.5,
            customdata=sub[["attack_count","mean_risk_score","mean_flow_duration","Category","Scan_Type","Rank"]].values,
            hovertemplate=(
                "<b>%{y}</b><br>"
                "PVI: <b>%{x:,.0f}</b><br>"
                "Rank: #%{customdata[5]}<br>"
                "Attack Flows: %{customdata[0]}<br>"
                "Mean Risk Score: %{customdata[1]:.1f}/100<br>"
                "Mean Flow Duration: %{customdata[2]:,.0f} µs<br>"
                "Port Category: %{customdata[3]}<br>"
                "Scan Classification: %{customdata[4]}<br>"
                "<extra></extra>"
            ),
        ))

    # Add rank labels inside bars
    for _, row in plot30.iterrows():
        fig30.add_annotation(
            x=row["Port_Vulnerability_Index"] / 2,
            y=row["Port_Label"],
            text=f"PVI {int(row['Port_Vulnerability_Index'])}",
            showarrow=False,
            font=dict(size=9, color="white"),
            xanchor="center",
        )

    # Tier boundary lines
    for pvi_thresh, label, colour in [(1500, "Tier 1 / Tier 2 boundary", "#dc2626"), (1000, "Tier 2 / Tier 3 boundary", "#ea580c")]:
        fig30.add_vline(
            x=pvi_thresh, line_dash="dot", line_color=colour, line_width=1.5,
            annotation_text=label,
            annotation_position="top",
            annotation_font_size=10,
            annotation_font_color=colour,
        )

    fig30.update_layout(
        title="Top 30 Ports — Future Attack Risk Projection (PVI, Tiered by Severity)",
        xaxis_title="Port Vulnerability Index  (PVI = Attack Flows × Mean Risk Score)",
        yaxis_title="",
        yaxis=dict(tickfont=dict(size=10)),
        legend=dict(title="Risk Tier", orientation="v", x=1.01, y=1),
        barmode="stack",
        height=720,
        hovermode="closest",
        margin=dict(r=160),
    )
    st.plotly_chart(fig30, use_container_width=True)

    # ---- Reading guide below chart
    st.caption(
        "📌 **How to read this chart:**  "
        "Each bar = one destination port, labelled with its rank, port number, and service name.  "
        "**Bar length = PVI** (longer = higher projected risk).  "
        "**Bar colour = risk tier** (red = critical, orange = high, green = elevated).  "
        "**Hover** over any bar to see attack flow count, mean risk score, flow duration, and scan type.  "
        "The dashed vertical lines mark tier boundaries (1,500 and 1,000 PVI)."
    )

    # ---- Tiered summary metrics
    mc1, mc2, mc3, mc4 = st.columns(4)
    mc1.metric("🔴 Critical Ports",  str(len(tier1_ports)),  help="PVI > 1,500 — highest projected risk")
    mc2.metric("🟠 High-Risk Ports", str(len(tier2_ports)),  help="PVI 1,000–1,500 — frequently scanned")
    mc3.metric("🟢 Elevated Ports",  str(len(tier3_ports)),  help="PVI 500–999 — consistently scanned")
    mc4.metric("Total Ports Scanned", f"{total_ports:,}",   help="All unique ports probed across the full capture")

    st.markdown("---")

    # ---- Technical conclusions — neat, section by section
    r1 = top30.iloc[0]
    r2 = top30.iloc[1] if len(top30) > 1 else r1
    r3 = top30.iloc[2] if len(top30) > 2 else r2
    r1_svc = _svc(int(r1["Destination Port"]))
    r2_svc = _svc(int(r2["Destination Port"]))
    r3_svc = _svc(int(r3["Destination Port"]))

    # -- Section A: Top port insight
    st.markdown("#### 🔴 Tier 1 — Critical Risk Ports")
    for _, row in tier1_ports.iterrows():
        svc   = _svc(int(row["Destination Port"]))
        dur_ms = row["mean_flow_duration"] / 1000
        st.success(
            f"**Port {int(row['Destination Port'])} ({svc}) — Rank #{int(row['Rank'])} | PVI: {int(row['Port_Vulnerability_Index']):,}**\n\n"
            f"- **Attack flows:** {int(row['attack_count'])} recorded PortScan flows\n"
            f"- **Mean Risk Score:** {row['mean_risk_score']:.1f}/100 "
            + ("— *lower than typical because scanner sent full application-layer requests (banner grabbing), not just SYN probes*"
               if row["mean_risk_score"] < 90 else "— *maximum confidence detection*")
            + f"\n- **Mean flow duration:** {dur_ms:,.2f} ms "
            + ("— *long duration confirms the scanner waited for HTTP banner responses; this is reconnaissance beyond port discovery*"
               if dur_ms > 100 else "— *short duration, automated SYN probe*")
            + f"\n- **Scan classification:** {row['Scan_Type']}\n\n"
            f"**What this means:** Port {int(row['Destination Port'])} ({svc}) was the most heavily attacked service in this capture. "
            "An attacker probing HTTP does not just check if the port is open — they retrieve version banners, server headers, "
            "and CMS fingerprints. This information is used to identify specific vulnerabilities to exploit next. "
            "**Immediate action: disable server version headers, enforce WAF rules, and review all HTTP-exposed endpoints.**"
        )

    # -- Section B: Tier 2 highlight
    st.markdown("#### 🟠 Tier 2 — High-Risk Ports")
    tier2_list = tier2_ports.head(5)  # show top 5 of tier 2
    tier2_lines = []
    for _, row in tier2_list.iterrows():
        svc = _svc(int(row["Destination Port"]))
        tier2_lines.append(
            f"- **Port {int(row['Destination Port'])} ({svc})** | Rank #{int(row['Rank'])} | "
            f"PVI: {int(row['Port_Vulnerability_Index']):,} | "
            f"{int(row['attack_count'])} flows | Risk: {row['mean_risk_score']:.0f}/100 | "
            f"Duration: {row['mean_flow_duration']:.0f} µs | Type: {row['Scan_Type']}"
        )
    st.warning(
        f"**{len(tier2_ports)} ports** fall in Tier 2 (PVI 1,000–1,500). Top 5 shown:\n\n"
        + "\n".join(tier2_lines)
        + f"\n\n**Pattern:** All Tier 2 ports received **Pure SYN scans** (sub-millisecond duration, ~2 bytes/packet). "
        "These are port-open/closed discovery probes — the scanner was mapping which services are reachable. "
        "Ports that responded with SYN-ACK are confirmed open and are likely the next phase of exploitation targets. "
        "**Action: close all unused ports in this tier. Enable SYN rate-limiting and IDS signatures for SYN floods.**"
    )

    # -- Section C: Tier 3 summary
    st.markdown("#### 🟢 Tier 3 — Elevated Risk Ports")
    st.info(
        f"**{len(tier3_ports)} ports** fall in Tier 3 (PVI 500–999). "
        f"These ports were scanned with {int(tier3_ports['attack_count'].mean())} flows on average "
        f"at a mean Risk Score of {tier3_ports['mean_risk_score'].mean():.0f}/100. "
        "All are Pure SYN scans — consistent with a wide-sweep automated scanner "
        "probing all reachable ports in sequence.\n\n"
        "**Action:** These ports are lower priority than Tiers 1 and 2 — apply standard hardening: "
        "disable unused services, review firewall rules, and add to IDS watchlist."
    )

    st.markdown("---")

    # -- Section D: PVI spread analysis
    st.markdown("#### 📊 PVI Spread Analysis — How Concentrated Is the Risk?")
    st.caption(
        "If a small number of ports hold most of the PVI, risk is concentrated and easy to defend. "
        "If PVI is spread evenly, the entire port range needs attention."
    )
    spread_col1, spread_col2 = st.columns(2)
    with spread_col1:
        st.metric("Top 10 ports' share of total PVI", f"{top10_pct:.1f}%")
        st.metric("Top 30 ports' share of total PVI", f"{top30_pct:.1f}%")
    with spread_col2:
        st.metric("Remaining ports (31–994)", f"{total_ports - 30:,} ports")
        st.metric("Their combined PVI share", f"{100 - top30_pct:.1f}%")

    st.success(
        f"**📋 Final Conclusion — Future Risk Projection:**\n\n"
        f"The top 30 ports hold only **{top30_pct:.1f}% of total PVI** across all {total_ports:,} scanned ports. "
        f"The remaining **{total_ports - 30:,} ports** collectively hold **{100 - top30_pct:.1f}% of PVI**. "
        "This means attack risk is **widely dispersed** — the scanner probed the entire port space, "
        "not just known high-value services.\n\n"
        "**Three-level defence strategy based on this data:**\n\n"
        f"1. 🔴 **Immediate (Tier 1 — {len(tier1_ports)} port{'s' if len(tier1_ports)!=1 else ''}):** "
        "Patch and harden services where application-layer probes were detected. "
        "Disable version banners. Enforce WAF/firewall rules. Review for active exploitability.\n\n"
        f"2. 🟠 **Short-term (Tier 2 — {len(tier2_ports)} ports):** "
        "Close all ports not running required services. Enable SYN rate-limiting. "
        "Deploy IDS signatures for SYN scan patterns on these ports.\n\n"
        f"3. 🟢 **Ongoing (Tier 3 + remaining {total_ports - 30:,} ports):** "
        "Apply network-wide SYN flood protection. Run regular port audits. "
        "Monitor with a SIEM for any future scanning activity across the full port range."
    )

    st.markdown("---")

    # Anomaly profile
    st.subheader("Anomalous BENIGN Flows — Detection Blind Spots")
    st.caption(
        "⚠️ **What are anomalous BENIGN flows?** These are flows labelled as normal (BENIGN) in the dataset "
        "but which scored **High or Critical** (Risk Score ≥ 50) by the risk engine. "
        "They behave statistically like attack flows — either they are misclassified in the original dataset, "
        "or they represent legitimate network behaviour that happens to look like a scan. "
        "Either way, they represent the **blind spots** of this risk scoring approach and must be reviewed manually."
    )
    anomalous = load_anomalous_benign_flows()
    col_metric, col_insight = st.columns([1, 3])
    with col_metric:
        st.metric("Anomalous BENIGN Flows", f"{len(anomalous):,}", help="Risk Score ≥ 50 despite BENIGN label")
    with col_insight:
        anom_pct = len(anomalous) / 5000 * 100
        st.info(
            f"📌 **Anomaly insight:** {len(anomalous):,} out of 5,000 BENIGN flows ({anom_pct:.1f}%) "
            "triggered High/Critical risk scores. This false-positive rate is an important calibration signal — "
            "it shows the limits of purely statistical scoring without network context."
        )
    st.caption(
        "📋 **Table below:** Top 20 anomalous BENIGN flows sorted by Risk Score. "
        "The Score_Rule columns show which rules fired — most anomalous BENIGN flows are flagged "
        "by Rule 1 (very short duration) or Rule 3 (small bytes per packet), suggesting that "
        "some legitimate traffic (e.g. heartbeats, keepalives, DNS) shares structural features with scans."
    )
    st.dataframe(anomalous.head(20), use_container_width=True)
    if len(anomalous) > 0 and "Risk_Score" in anomalous.columns:
        anom_mean_score = anomalous["Risk_Score"].mean()
        # Find which rule column has the highest mean (most responsible for false positives)
        fp_rule_cols = [c for c in ["Score_Rule1","Score_Rule2","Score_Rule3","Score_Rule4","Score_Rule5"] if c in anomalous.columns]
        fp_rule_names = {
            "Score_Rule1": "Rule 1 (very short Flow Duration)",
            "Score_Rule2": "Rule 2 (SYN/RST Ratio)",
            "Score_Rule3": "Rule 3 (small Bytes per Packet)",
            "Score_Rule4": "Rule 4 (Packet Rate Asymmetry)",
            "Score_Rule5": "Rule 5 (Short Flow Flag)",
        }
        if fp_rule_cols:
            fp_top_rule = anomalous[fp_rule_cols].mean().idxmax()
            fp_top_name = fp_rule_names.get(fp_top_rule, fp_top_rule)
            st.success(
                f"**📋 Result:** The {len(anomalous):,} anomalous BENIGN flows have a mean Risk Score of "
                f"**{anom_mean_score:.1f}/100**. The main driver is **{fp_top_name}** — "
                f"which contributes an average of {anomalous[fp_rule_cols].mean()[fp_top_rule]:.1f}/20 points to these flows.\n\n"
                "**What this means in simple terms:** Some normal network traffic — such as very short "
                "keepalive packets, DNS queries, or ICMP pings — is structurally similar to PortScan probes. "
                "The scoring engine cannot distinguish them without additional context (e.g., port number, "
                "connection history, or whether the flow is part of an established session). "
                "These flows represent **known limitations** of statistics-only scoring — a human analyst "
                "or additional context rules would be needed to clear them."
            )

    st.markdown("---")

    # Analytics Charter
    st.subheader("📋 AI Governance & Analytics Charter")
    st.caption(
        "This document describes the platform's purpose, methods, limitations, and responsible use guidelines. "
        "It is the governance artefact for this analytics system — equivalent to a model card for ML systems. "
        "Expand to read the full charter before deploying or sharing findings from this platform."
    )
    with st.expander("📋 View Full Analytics Charter & Governance Document"):
        charter = load_analytics_charter()
        st.markdown(charter)
