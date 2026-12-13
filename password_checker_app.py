import hashlib
import math
import secrets
import string
from typing import List, Optional

import requests
import streamlit as st

# Page configuration
st.set_page_config(
    page_title="Password Strength & Breach Checker",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# Custom CSS for animated background and styling
st.markdown(
    """
<style>
@keyframes fall {
    0% { transform: translateY(-10%) rotate(0deg); opacity: 0.8; }
    100% { transform: translateY(100vh) rotate(360deg); opacity: 0; }
}
.falling-element {
    position: fixed;
    top: -10%;
    color: rgba(255, 255, 255, 0.4);
    pointer-events: none;
    animation: fall 10s linear infinite;
    font-size: 20px;
    z-index: 0;
}
.stApp {
    background: linear-gradient(135deg, #0f172a 0%, #1e293b 50%, #0f172a 100%);
    color: white;
}
.welcome-banner {
    background: rgba(255, 255, 255, 0.05);
    border: 1px solid rgba(255, 255, 255, 0.1);
    padding: 3rem;
    border-radius: 20px;
    text-align: center;
    margin-bottom: 2rem;
    backdrop-filter: blur(10px);
}
</style>
""",
    unsafe_allow_html=True,
)

# Render background animation elements
st.markdown('<div class="falling-element" style="left: 10%;">❄️</div>', unsafe_allow_html=True)
st.markdown('<div class="falling-element" style="left: 25%; animation-duration: 12s;">🌸</div>', unsafe_allow_html=True)
st.markdown('<div class="falling-element" style="left: 45%; animation-duration: 8s;">❄️</div>', unsafe_allow_html=True)
st.markdown('<div class="falling-element" style="left: 70%; animation-duration: 14s;">🌸</div>', unsafe_allow_html=True)
st.markdown('<div class="falling-element" style="left: 85%; animation-duration: 9s;">❄️</div>', unsafe_allow_html=True)

# Welcome Screen Section
with st.container():
    st.markdown(
        """
<div class="welcome-banner">
    <h1 style="color: #38bdf8;">Welcome to Password Strength & Breach Checker</h1>
    <p style="font-size: 1.2rem; color: #94a3b8;">Real-time entropy estimation, pattern analysis, and privacy-preserving breach detection</p>
    <p style="font-weight: bold; color: #38bdf8; margin-top: 20px;">Made by FGIETians</p>
</div>
""",
        unsafe_allow_html=True,
    )


# --- BACKEND LOGIC ---
def check_common_patterns(pwd: str) -> List[str]:
    patterns = {
        "Sequential": ["123456", "abcdef", "qwerty", "admin", "password", "welcome"],
        "Repeated": ["aaaaa", "11111", "abcabc"],
    }
    found = []
    lower = pwd.lower()
    for category, items in patterns.items():
        for item in items:
            if item in lower:
                found.append(f"Contains common {category} pattern ('{item}')")
                break
    return found


def calculate_entropy(pwd: str) -> float:
    if not pwd:
        return 0.0
    pool = 0
    if any(c.islower() for c in pwd):
        pool += 26
    if any(c.isupper() for c in pwd):
        pool += 26
    if any(c.isdigit() for c in pwd):
        pool += 10
    if any(c in string.punctuation for c in pwd):
        pool += 32
    if pool == 0:
        pool = 94
    entropy = len(pwd) * math.log2(pool)
    return round(entropy, 2)


def estimate_crack_time(entropy: float) -> str:
    if entropy <= 0:
        return "Immediate"
    guesses_per_sec = 10_000_000_000  # 10 Billion
    if entropy > 100:
        return "Billions of years+"
    total_guesses = 2 ** entropy
    seconds = total_guesses / guesses_per_sec
    if seconds < 60:
        return f"{int(seconds)} seconds"
    minutes = seconds / 60
    if minutes < 60:
        return f"{int(minutes)} minutes"
    hours = minutes / 60
    if hours < 24:
        return f"{int(hours)} hours"
    days = hours / 24
    if days < 365:
        return f"{int(days)} days"
    years = days / 365
    if years >= 1_000_000_000:
        return "Billions of years+"
    return f"{int(years):,} years"


def check_hibp_breach(pwd: str) -> Optional[int]:
    sha1 = hashlib.sha1(pwd.encode("utf-8")).hexdigest().upper()
    prefix = sha1[:5]
    suffix = sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    try:
        response = requests.get(url, timeout=5)
        if response.status_code != 200:
            return None
        for line in response.text.splitlines():
            if ":" not in line:
                continue
            hash_part, count = line.split(":", 1)
            if hash_part.strip() == suffix:
                return int(count.strip())
        return 0
    except Exception:
        return None


def generate_strong_password(
    length: int,
    use_upper: bool,
    use_lower: bool,
    use_digits: bool,
    use_special: bool,
) -> str:
    char_pool = ""
    if use_lower:
        char_pool += string.ascii_lowercase
    if use_upper:
        char_pool += string.ascii_uppercase
    if use_digits:
        char_pool += string.digits
    if use_special:
        char_pool += string.punctuation
    if not char_pool:
        char_pool = string.ascii_letters + string.digits
    return "".join(secrets.choice(char_pool) for _ in range(length))


# --- UI IMPLEMENTATION ---
tab1, tab2 = st.tabs(["🔍 Analyze & Breach Check", "🔐 Password Generator"])

with tab1:
    st.markdown("### Password & Breach Analysis")
    st.caption(
        "Enter a password to evaluate its strength, patterns, and exposure in public leaks."
    )
    password = st.text_input(
        "Enter a password to evaluate", type="password", key="eval_input"
    )

    if password:
        entropy = calculate_entropy(password)
        crack_time = estimate_crack_time(entropy)
        patterns = check_common_patterns(password)

        # Display Entropy & Crack Time
        col1, col2 = st.columns(2)
        with col1:
            st.metric("Estimated Entropy", f"{entropy} bits")
            if entropy < 40:
                st.error("Strength: Weak")
            elif entropy < 60:
                st.warning("Strength: Moderate")
            else:
                st.success("Strength: Strong")
        with col2:
            st.metric("Estimated Offline Crack Time", crack_time)
            st.caption(
                "Assumes an attacker GPU brute-force rate of 10 billion guesses/second."
            )

        # Display Patterns
        if patterns:
            st.warning("⚠️ Pattern Analysis:")
            for p in patterns:
                st.write(f"- {p}")
        else:
            st.success("✔ No obvious sequential or repeated patterns detected.")

        # Breach Check Section
        st.divider()
        st.markdown("### 🌐 Breach Search (k-Anonymity)")
        if st.button("Check if Leaked"):
            with st.spinner("Hashing locally and querying HIBP..."):
                breach_count = check_hibp_breach(password)
            if breach_count is None:
                st.error(
                    "Could not reach Have I Been Pwned API. Please check your connection."
                )
            elif breach_count > 0:
                st.error(
                    f"⚠️ Compromised! This password appears in {breach_count:,} known data breaches."
                )
            else:
                st.success(
                    "✔ Secure! This password was not found in known public breach databases."
                )

with tab2:
    st.markdown("### Secure Password Generator")
    st.caption(
        "Generate cryptographically secure passwords using Python's secrets module."
    )
    with st.container():
        length = st.slider("Password Length", min_value=8, max_value=64, value=16)
        col_u, col_l = st.columns(2)
        with col_u:
            use_upper = st.checkbox("Include Uppercase (A-Z)", value=True)
        with col_l:
            use_lower = st.checkbox("Include Lowercase (a-z)", value=True)
        col_d, col_s = st.columns(2)
        with col_d:
            use_digits = st.checkbox("Include Digits (0-9)", value=True)
        with col_s:
            use_special = st.checkbox("Include Special Chars (!@#$)", value=True)

        if st.button("Generate Secure Password"):
            if not (use_upper or use_lower or use_digits or use_special):
                st.error("Please select at least one character set.")
            else:
                new_pwd = generate_strong_password(
                    length, use_upper, use_lower, use_digits, use_special
                )
                st.code(new_pwd, language=None)
                st.toast("Password generated!")

st.divider()
st.caption("💡 Tip: Use this tool to generate unique passphrases for every account.")
