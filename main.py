# main.py (수정본: generate_content에 직접 토큰 파라미터 전달하지 않음)
from dotenv import load_dotenv
import os
import json
from jinja2 import Template
import google.generativeai as genai
import sys
import time
import signal
from reporter import generate_html_report
from jira_integration import make_jira_payload

load_dotenv()  # .env 사용 중이면 로드

# 모델 설정 (환경에서 접근 가능한 모델 이름 사용)
MODEL_SUMMARY = "models/gemini-2.5-flash-preview-05-20"
MODEL_HIGH_QUALITY = "models/gemini-2.5-pro-preview-03-25"  # 고위험 정교화용 (선택)

SAMPLE_PATH = "samples/zap_xss_sample.json"

# --------------------------
# 안전한 모델 호출 (타임아웃, 프롬프트 기반 길이 제어)
# --------------------------
class TimeoutException(Exception):
    pass

def _timeout_handler(signum, frame):
    raise TimeoutException("LLM 호출 타임아웃")

def call_model_safe(prompt, model_name=MODEL_SUMMARY, timeout_seconds=30, short_mode=True):
    """
    안전한 LLM 호출:
      - timeout_seconds: 호출 타임아웃 (초)
      - short_mode: True면 프롬프트 뒤에 '간결하게' 지시어를 추가하여 출력 길이 제한 유도
    주의: 현재 설치된 SDK 버전에서 generate_content에 직접 토큰 인자 전달이 지원되지 않을 수 있으므로
    파라미터 전달 대신 프롬프트 지시어로 길이를 제어합니다.
    """
    # 프롬프트 기반 길이 제어
    safe_prompt = prompt
    if short_mode:
        # 한국어 지시어로 간결하게 요청
        safe_prompt = prompt + "\n\n(응답은 간결하게, 핵심만 300단어 이내로 작성하고 코드 예시는 간단히 제공하세요.)"

    # register timeout handler (Unix/macOS)
    signal.signal(signal.SIGALRM, _timeout_handler)
    signal.alarm(timeout_seconds)
    start = time.time()
    try:
        model = genai.GenerativeModel(model_name)
        # 현재 버전의 SDK에 맞춰 generate_content는 키워드 인자 없이 호출
        resp = model.generate_content(safe_prompt)
        text = getattr(resp, "text", str(resp))
        elapsed = time.time() - start
        return f"[OK in {elapsed:.1f}s]\n" + text
    except TimeoutException as te:
        return f"LLM 호출 타임아웃({timeout_seconds}s): {te}"
    except Exception as e:
        return f"LLM 호출 실패: {e}"
    finally:
        signal.alarm(0)  # cancel alarm

# --------------------------
# ZAP 파서 / 스코어링 / 프롬프트
# --------------------------
def parse_zap(path):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    results = []
    for site in data.get("site", []):
        host = site.get("name")
        for i, a in enumerate(site.get("alerts", [])):
            results.append({
                "id": f"zap-{i}",
                "host": host,
                "title": a.get("alert"),
                "cwe": a.get("cweid"),
                "cvss": a.get("cvss") or 0,
                "evidence": a.get("evidence") or a.get("otherinfo") or "",
                "raw": a,
                "scanner": "OWASP ZAP",
                "asset_criticality": "PROD",
                "cve": a.get("cve")
            })
    return results

def score_vuln(v):
    try:
        cvss = float(v.get("cvss") or 0)
    except:
        cvss = 0.0
    base = cvss * 7
    base += 20 if v.get("asset_criticality") == "PROD" else 0
    base += 10 if v.get("evidence") else 0
    score = int(min(max(base, 0), 100))
    v["priority_score"] = score
    v["priority_label"] = "Critical" if score >= 75 else ("High" if score >= 50 else ("Medium" if score >= 25 else "Low"))
    return v

PROMPT_TPL = """
다음은 보안 취약점 항목입니다. 아래 정보를 참고하여 출력 형식을 지켜 요약 및 권고를 작성하세요.

항목: {{ vuln | tojson }}

출력 형식(한국어):
1) 관리자용 한 문장 요약:
2) 개발자용 기술 설명(원인, 관련 코드/증거 포함):
3) 우선순위 판단 및 근거(숫자 점수 포함):
4) 구체적 수정 방법(코드/설정 예시 포함):
5) 검증 방법(재스캔에서 확인할 항목):
6) 추천 완료 기한(예: 48시간, 7일 등):
"""

def render_prompt(vuln):
    tpl = Template(PROMPT_TPL)
    return tpl.render(vuln=vuln)

# --------------------------
# main pipeline
# --------------------------
def main():
    # 인증/환경 체크
    gac = os.getenv("GOOGLE_APPLICATION_CREDENTIALS")
    if not gac or not os.path.exists(gac):
        print("ERROR: GOOGLE_APPLICATION_CREDENTIALS 가 설정되어 있지 않거나 파일이 존재하지 않습니다.")
        print("경로 예시: /Users/you/Desktop/Legend_AI/key.json")
        sys.exit(1)
    print("Using ADC:", gac)
    print("Using model:", MODEL_SUMMARY)

    # 샘플 파싱
    if not os.path.exists(SAMPLE_PATH):
        print(f"샘플 파일 없음: {SAMPLE_PATH} — samples 디렉토리에 zap 샘플을 넣어주세요.")
        sys.exit(1)

    vulns = parse_zap(SAMPLE_PATH)
    processed = []
    for v in vulns:
        v = score_vuln(v)
        prompt = render_prompt(v)
        print(f"\n요청: {v['title']} ({v['priority_label']} {v['priority_score']}) — 모델에 쿼리 중...")

        # Flash 모델로 1차 요약 (안전 호출)
        summary = call_model_safe(prompt, model_name=MODEL_SUMMARY, timeout_seconds=30, short_mode=True)

        # 고위험이면 Pro로 정교화(타임아웃 더 길게)
        if v["priority_score"] >= 75:
            print("고위험 항목 — Pro 모델로 정교화 요청...")
            refined = call_model_safe(prompt, model_name=MODEL_HIGH_QUALITY, timeout_seconds=45, short_mode=True)
            v["summary_text"] = refined if (not refined.startswith("LLM 호출 실패") and not refined.startswith("LLM 호출 타임아웃")) else summary
        else:
            v["summary_text"] = summary

        processed.append(v)
        time.sleep(0.3)  # 호출 빈도 완화

    # --------------------------
    # 리포트 + Jira payload 생성 (항상 processed 기준)
    # --------------------------
    try:
        report_path = generate_html_report(processed, out_path="report.html")
        print("생성된 리포트:", report_path)
    except Exception as e:
        print("리포트 생성 실패:", e)

    try:
        jira_payloads = [make_jira_payload(v) for v in processed]
        with open("jira_payloads.json", "w", encoding="utf-8") as f:
            json.dump(jira_payloads, f, ensure_ascii=False, indent=2)
        print("Jira payloads saved: jira_payloads.json")
    except Exception as e:
        print("Jira payloads 생성 실패:", e)

    # 콘솔에 요약 출력 (간단)
    for p in processed:
        print("\n-----")
        print(f"{p['title']} | {p['priority_label']} ({p['priority_score']})")
        print(p['summary_text'][:2000])

if __name__ == "__main__":
    main()

