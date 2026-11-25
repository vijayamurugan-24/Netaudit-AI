import os
import json
from dotenv import load_dotenv

load_dotenv()

def enrich_with_ai(df_results, config_text: str, vendor: str, framework: str):
    """
    Uses Gemini to generate context-aware risk analysis and exact CLI remediation
    for failed controls. Falls back gracefully if no API key is configured.
    """
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    failed_rows = df_results[df_results["Status"] == "FAIL"]

    if failed_rows.empty or not api_key or api_key == "your_api_key_here":
        return df_results, False

    try:
        from google import genai
        client = genai.Client(api_key=api_key)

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

        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=prompt,
        )
        raw_text = response.text.strip().removeprefix("```json").removesuffix("```").strip()
        ai_data = json.loads(raw_text)

        for idx, row in df_results.iterrows():
            rule_id = row["Rule ID"]
            if row["Status"] == "FAIL" and rule_id in ai_data:
                df_results.at[idx, "AI Risk & Remediation"] = ai_data[rule_id].get("insight", row["AI Risk & Remediation"])
                df_results.at[idx, "Remediation CLI"] = ai_data[rule_id].get("cli", row["Remediation CLI"])

        return df_results, True

    except Exception as e:
        print(f"AI Enrichment fallback triggered: {e}")
        return df_results, False