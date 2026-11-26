import os
import json
import time
import streamlit as st
from dotenv import load_dotenv

load_dotenv(override=True)

def _get_api_key() -> str:
    """Fetches GEMINI_API_KEY from Streamlit Secrets (Cloud) or .env (Local)."""
    try:
        if "GEMINI_API_KEY" in st.secrets:
            return str(st.secrets["GEMINI_API_KEY"]).strip()
    except Exception:
        pass
    load_dotenv(override=True)
    return os.getenv("GEMINI_API_KEY", "").strip()

def enrich_with_ai(df_results, config_text: str, vendor: str, framework: str):
    """
    Uses Gemini (v1beta) to generate context-aware risk analysis and exact CLI
    remediation for failed controls, with automatic retry and model fallback.
    Returns: (df_results, ai_active: bool, error_message: str | None)
    """
    api_key = _get_api_key()
    failed_rows = df_results[df_results["Status"] == "FAIL"]

    if failed_rows.empty:
        return df_results, False, None

    if not api_key or api_key == "your_api_key_here":
        return df_results, False, "Missing GEMINI_API_KEY in environment or Streamlit Secrets."

    try:
        from google import genai
        from google.genai import types

        client = genai.Client(
            api_key=api_key,
            http_options=types.HttpOptions(api_version="v1beta")
        )

        violations = failed_rows[["Rule ID", "Control", "Severity", "Matched Line"]].to_dict(orient="records")
        prompt = f"""
        You are a senior network security auditor analyzing a {vendor} configuration against {framework}.
        Here are the failed compliance controls detected:
        {json.dumps(violations, indent=2)}

        Relevant device configuration snippet:
        ```
        {config_text[:3000]}
        ```

        For EACH failed Rule ID, return a JSON object mapping Rule ID to:
        - "insight": 1-2 crisp sentences explaining the specific exploit risk in this config.
        - "cli": Exact copy-pasteable {vendor} CLI commands tailored to the context of this config.

        Return ONLY valid JSON. Example format:
        {{"CIS-1.1.1": {{"insight": "...", "cli": "..."}}}}
        """

        response = None
        last_err = None
        fallback_models = ["gemini-3.8-flash", "gemini-3.8-flash-lite", "gemini-3.5-flash-lite"]

        for model_name in fallback_models:
            for attempt in range(2):
                try:
                    response = client.models.generate_content(
                        model=model_name,
                        contents=prompt,
                    )
                    break
                except Exception as e:
                    last_err = e
                    if "503" in str(e) or "429" in str(e):
                        time.sleep(1.5)
                        continue
                    break
            if response is not None:
                break

        if response is None:
            raise last_err

        raw_text = response.text.strip().removeprefix("```json").removesuffix("```").strip()
        ai_data = json.loads(raw_text)

        for idx, row in df_results.iterrows():
            rule_id = row["Rule ID"]
            if row["Status"] == "FAIL" and rule_id in ai_data:
                df_results.at[idx, "AI Risk & Remediation"] = ai_data[rule_id].get("insight", row["AI Risk & Remediation"])
                df_results.at[idx, "Remediation CLI"] = ai_data[rule_id].get("cli", row["Remediation CLI"])

        return df_results, True, None

    except Exception as e:
        err_str = str(e)
        print(f"AI Enrichment fallback triggered: {err_str}")
        return df_results, False, err_str