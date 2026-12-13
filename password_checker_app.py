"""
Password Strength & Breach Checker (BCS752 / BCS753 Project)
------------------------------------------------------------
A privacy-preserving password analyzer, Have I Been Pwned (HIBP) breach
checker using k-anonymity, and cryptographically secure password generator.

Run with:
    pip install -r requirements.txt
    streamlit run password_checker_app.py
"""

from __future__ import annotations

import hashlib
import math
import re
import secrets
import string
from typing import Dict, List, Optional, Tuple

import requests
import streamlit as st

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"

COMMON_PASSWORDS = {
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "password",
    "password123",
    "qwerty",
    "qwerty123",
    "abc123",
    "admin",
    "admin123",
    "welcome",
    "letmein",
    "iloveyou",
    "monkey",
    "dragon",
    "football",
    "india123",
    "pass@123",
    "test123",
}

SEQUENTIAL_PATTERNS = [
    "0123456789",
    "abcdefghijklmnopqrstuvwxyz",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
]


def calculate_entropy(password: str) -> Tuple[float, int]:
    """Return (entropy_bits, character_pool_size) using E = L * log2(R)."""
    if not password:
        return 0.0, 0

    pool_size = 0
    if any(c.islower() for c in password):
        pool_size += 26
    if any(c.isupper() for c in password):
        pool_size += 26
    if any(c.isdigit() for c in password):
        pool_size += 10
    if any(c in string.punctuation or c.isspace() for c in password):
        pool_size += 32

    if pool_size == 0:
        pool_size = 26

    entropy = len(password) * math.log2(pool_size)
    return round(entropy, 2), pool_size


def estimate_crack_time(entropy_bits: float, guesses_per_sec: float = 1e10) -> str:
    """Estimate average offline brute-force crack time at 10 billion guesses/sec."""
    if entropy_bits <= 0:
        return "Instantly"

    # Average guesses needed is half the search space: 2^(E - 1)
    seconds = (2 ** max(entropy_bits - 1, 0)) / guesses_per_sec

    if seconds < 1:
        return "Instantly"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.1f} minutes"
    hours = minutes / 60
    if hours < 24:
        return f"{hours:.1f} hours"
    days = hours / 24
    if days < 365:
        return f"{days:.1f} days"
    years = days / 365.25
    if years < 1_000:
        return f"{years:,.1f} years"
    if years < 1_000_000:
        return f"{years / 1_000:,.1f} thousand years"
    if years < 1_000_000_000:
        return f"{years / 1_000_000:,.1f} million years"
    return "Billions of years+"


def has_sequential_pattern(password: str, min_len: int = 4) -> bool:
    """Detect common keyboard or alphanumeric sequences of length >= min_len."""
    lower = password.lower()
    for seq in SEQUENTIAL_PATTERNS:
        rev_seq = seq[::-1]
        for i in range(len(seq) - min_len + 1):
            chunk = seq[i : i + min_len]
            if chunk in lower or rev_seq[i : i + min_len] in lower:
                return True
    return False


def analyze_password(password: str) -> Dict[str, object]:
    """Evaluate password strength, criteria checklist, and actionable feedback."""
    entropy, pool_size = calculate_entropy(password)
    crack_time = estimate_crack_time(entropy)

    checks = {
        "At least 12 characters long": len(password) >= 12,
        "Contains lowercase letters (a-z)": any(c.islower() for c in password),
        "Contains uppercase letters (A-Z)": any(c.isupper() for c in password),
        "Contains numbers (0-9)": any(c.isdigit() for c in password),
        "Contains special symbols (!@#$...)": any(c in string.punctuation for c in password),
        "Not a common dictionary password": password.lower() not in COMMON_PASSWORDS,
        "No 3+ repeated characters (e.g., aaa)": not bool(re.search(r"(.)\1\1", password)),
        "No obvious keyboard/number sequences": not has_sequential_pattern(password),
    }

    score = 0
    # Length score (up to 35 points)
    if len(password) >= 16:
        score += 35
    elif len(password) >= 12:
        score += 28
    elif len(password) >= 8:
        score += 15
    else:
        score += len(password) * 1.5

    # Character variety score (up to 40 points)
    variety_keys = [
        "Contains lowercase letters (a-z)",
        "Contains uppercase letters (A-Z)",
        "Contains numbers (0-9)",
        "Contains special symbols (!@#$...)",
    ]
    score += sum(10 for k in variety_keys if checks[k])

    # Entropy bonus (up to 25 points)
    if entropy >= 80:
        score += 25
    elif entropy >= 60:
        score += 20
    elif entropy >= 45:
        score += 12
    elif entropy >= 30:
        score += 6

    # Penalties for predictable patterns
    if not checks["Not a common dictionary password"]:
        score = min(score, 10)
    if not checks["No 3+ repeated characters (e.g., aaa)"]:
        score -= 10
    if not checks["No obvious keyboard/number sequences"]:
        score -= 15

    score = int(max(0, min(100, round(score))))

    if score < 25:
        label, color = "Very Weak", "#d93025"
    elif score < 50:
        label, color = "Weak", "#e37400"
    elif score < 70:
        label, color = "Fair", "#f9ab00"
    elif score < 85:
        label, color = "Strong", "#1e8e3e"
    else:
        label, color = "Very Strong", "#137333"

    suggestions: List[str] = []
    if len(password) < 12:
        suggestions.append("Increase length to at least 12–16 characters.")
    if not checks["Contains uppercase letters (A-Z)"]:
        suggestions.append("Add uppercase letters to expand the character pool.")
    if not checks["Contains lowercase letters (a-z)"]:
        suggestions.append("Add lowercase letters.")
    if not checks["Contains numbers (0-9)"]:
        suggestions.append("Include digits that aren't part of a date or sequence.")
    if not checks["Contains special symbols (!@#$...)"]:
        suggestions.append("Add special characters (e.g., !, @, #, %, &).")
    if not checks["Not a common dictionary password"]:
        suggestions.append("Avoid well-known passwords that appear in every breach list.")
    if not checks["No 3+ repeated characters (e.g., aaa)"]:
        suggestions.append("Avoid repeating the same character three or more times in a row.")
    if not checks["No obvious keyboard/number sequences"]:
        suggestions.append("Avoid keyboard or sequential patterns like '1234' or 'qwerty'.")

    return {
        "score": score,
        "label": label,
        "color": color,
        "entropy": entropy,
        "pool_size": pool_size,
        "crack_time": crack_time,
        "checks": checks,
        "suggestions": suggestions,
    }


def check_hibp_breach(password: str, timeout: int = 5) -> Tuple[Optional[int], str, str]:
    """
    Check if a password has appeared in known data breaches via HIBP k-anonymity.

    Only the first 5 characters of the SHA-1 hash are sent over HTTPS.
    Returns: (breach_count_or_None, sha1_prefix, status_message)
    """
    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hash[:5], sha1_hash[5:]

    try:
        response = requests.get(
            HIBP_RANGE_URL.format(prefix=prefix),
            headers={"Add-Padding": "true", "User-Agent": "CSE-Password-Checker-Project"},
            timeout=timeout,
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        return None, prefix, f"Could not reach Have I Been Pwned API: {exc}"

    for line in response.text.splitlines():
        if ":" not in line:
            continue
        hash_suffix, count_str = line.split(":", 1)
        if hash_suffix.strip() == suffix:
            count = int(count_str.strip())
            return count, prefix, "Match found in public breach database."

    return 0, prefix, "No match found in public breach database."


def generate_strong_password(
    length: int = 16,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
) -> str:
    """Generate a cryptographically secure random password using `secrets`."""
    pools: List[str] = []
    if use_lower:
        pools.append(string.ascii_lowercase)
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append("!@#$%^&*()-_=+[]{}|;:,.<>?")

    if not pools:
        raise ValueError("Select at least one character set.")

    effective_length = max(length, len(pools))
    # Guarantee at least one character from each chosen character set
    chars = [secrets.choice(pool) for pool in pools]
    all_chars = "".join(pools)
    chars.extend(secrets.choice(all_chars) for _ in range(effective_length - len(chars)))

    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def main() -> None:
    st.set_page_config(
        page_title="Password Strength & Breach Checker",
        page_icon="🔐",
        layout="centered",
    )

    st.title("🔐 Password Strength & Breach Checker")
    st.caption(
        "Real-time entropy estimation, pattern analysis, and privacy-preserving "
        "breach detection powered by SHA-1 k-anonymity."
    )

    with st.sidebar:
        st.header("How Privacy Works (k-Anonymity)")
        st.markdown(
            """
            1. Your password is hashed locally using **SHA-1**.
            2. Only the **first 5 hex characters** of the hash are sent to the
               Have I Been Pwned API.
            3. The API returns all leaked hash suffixes starting with that prefix.
            4. Matching happens **100% locally**—your actual password never
               leaves your device.
            """
        )
        st.info(
            "Crack-time estimates assume an offline GPU brute-force rate of "
            "**10 billion guesses/second**."
        )

    tab_analyze, tab_generate = st.tabs(["Analyze & Breach Check", "Password Generator"])

    with tab_analyze:
        show_pw = st.checkbox("Show password", value=False)
        password = st.text_input(
            "Enter a password to evaluate",
            type="default" if show_pw else "password",
            placeholder="Type or paste a test password...",
        )

        if password:
            result = analyze_password(password)
            score = int(result["score"])

            st.markdown(
                f"### Strength: <span style='color:{result['color']}'>{result['label']}</span> "
                f"({score}/100)",
                unsafe_allow_html=True,
            )
            st.progress(score / 100)

            col1, col2, col3 = st.columns(3)
            col1.metric("Entropy", f"{result['entropy']} bits")
            col2.metric("Character Pool", f"{result['pool_size']} chars")
            col3.metric("Est. Crack Time", str(result["crack_time"]))

            st.subheader("Data Breach Check (Have I Been Pwned)")
            if st.button("Check Public Breaches (k-Anonymity)", type="primary"):
                with st.spinner("Querying HIBP with 5-character SHA-1 prefix..."):
                    breach_count, prefix, status = check_hibp_breach(password)

                st.caption(f"SHA-1 prefix sent over HTTPS: `{prefix}` (remaining 35 chars kept local)")
                if breach_count is None:
                    st.warning(status)
                elif breach_count > 0:
                    st.error(
                        f"⚠️ Exposed **{breach_count:,}** times in known data breaches! "
                        "Do not use this password."
                    )
                else:
                    st.success("✅ Not found in any known public data breaches.")

            st.subheader("Security Criteria")
            for criterion, passed in result["checks"].items():
                icon = "✅" if passed else "❌"
                st.write(f"{icon} {criterion}")

            if result["suggestions"]:
                st.subheader("Recommendations")
                for tip in result["suggestions"]:
                    st.write(f"- {tip}")

    with tab_generate:
        st.subheader("Cryptographically Secure Password Generator")
        length = st.slider("Password length", min_value=8, max_value=32, value=16)

        c1, c2 = st.columns(2)
        use_upper = c1.checkbox("Uppercase (A-Z)", value=True)
        use_lower = c1.checkbox("Lowercase (a-z)", value=True)
        use_digits = c2.checkbox("Numbers (0-9)", value=True)
        use_symbols = c2.checkbox("Special Symbols (!@#$)", value=True)

        if st.button("Generate Strong Password", type="primary"):
            if not any([use_upper, use_lower, use_digits, use_symbols]):
                st.error("Please select at least one character type.")
            else:
                new_pw = generate_strong_password(
                    length=length,
                    use_upper=use_upper,
                    use_lower=use_lower,
                    use_digits=use_digits,
                    use_symbols=use_symbols,
                )
                st.code(new_pw, language=None)
                gen_result = analyze_password(new_pw)
                st.success(
                    f"Strength: **{gen_result['label']}** ({gen_result['score']}/100) — "
                    f"Entropy: **{gen_result['entropy']} bits** | "
                    f"Est. Crack Time: **{gen_result['crack_time']}**"
                )


if __name__ == "__main__":
    main()