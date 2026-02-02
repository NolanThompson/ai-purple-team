#!/usr/bin/env python3
import argparse, os, threading, sys, time
from modules import Pipeline
import io, contextlib

def start_spinner():
    spinning = True
    def spin():
        while spinning:
            for c in "/|-\\":
                sys.stdout.write(f"\rAnalyzing... {c}")
                sys.stdout.flush()
                time.sleep(0.16)
    t = threading.Thread(target=spin)
    t.daemon = True
    t.start()
    return lambda: setattr(sys.modules[__name__], "spinning", False)

spinning = False

def print_report(detection, artifact_paths, time_window, coverage):
    print("\n=== AI Purple-Team Correlated Report ===")
    print("Artifacts:", ", ".join(os.path.basename(p) for p in artifact_paths))
    print("Time window:", time_window[0], "→", time_window[1])
    if coverage < 0.25:
        print("NOTE: Low structured-field coverage detected; correlation confidence reduced.\n")

    print("\nEXEC SUMMARY\n", detection.get("exec_summary", "(none)"))

    print("\nFINDINGS (evidence-linked)")
    for idx, finding in enumerate(detection.get("findings", []), 1):
        print(f"\n{idx}. {finding['title']} [{finding.get('type','')}] ({finding['confidence']})")
        if finding.get("audit_note"):
            print("   Audit:", finding["audit_note"])
        print("   Evidence:", "; ".join(finding.get("evidence_refs", [])))
        if finding.get("impact"):
            print("   Impact:", finding["impact"])
        if finding.get("attack_defense_chain"):
            print("   Attack→Defense:")
            for step in finding["attack_defense_chain"][:6]:
                print("     -", step)
        if finding.get("next_steps"):
            print("   Next steps:")
            for step in finding["next_steps"][:8]:
                print("     -", step)

    if detection.get("open_questions"):
        print("\nOPEN QUESTIONS / NEEDS HUMAN VALIDATION")
        for question in detection["open_questions"]:
            print(" -", question)

    print("\n=== End Report ===\n")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("artifacts", nargs="+")
    parser.add_argument("--model", default="gpt-4.1-mini")
    parser.add_argument("--topk", type=int, default=5)
    parser.add_argument("--rules-dir", default=None, help="Directory of Sigma YAML rules for Azuma")
    args = parser.parse_args()

    global spinning
    spinning = True
    stop_spinner = start_spinner()

    pipeline = Pipeline(model=args.model, topk=args.topk, rules_dir=args.rules_dir)
    detection, time_window, coverage = pipeline.run(args.artifacts)

    stop_spinner()
    time.sleep(0.15)
    print("\rAnalyzing... done.")

    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        print_report(detection, args.artifacts, time_window, coverage)

    report_text = buffer.getvalue()

    print(report_text)
    
    with open("report_output.txt", "w") as f:
        f.write(report_text)

    print("\n[+] Report saved to report_output.txt")


if __name__ == "__main__":
    main()