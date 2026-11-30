"""Turns a detection into a plain-English explanation + recommended action.

This is the 'agent' step. Right now it is template-based so the demo works
offline; it can later be swapped for an LLM call with the same signature.
"""

TEMPLATES = {
    "port_scan": {
        "title": "Port Scan",
        "severity": "medium",
        "what": "touched {dports} different ports on {dst} in {window}s "
                "({syn_in} SYN probes, {stealth_in} stealth FIN/NULL/XMAS probes, "
                "{ack_in} bare ACKs) and sent almost no real data. {stealth_note}"
                "This is reconnaissance: mapping which services are open before an attack.",
        "why": "Blocking now stops the attacker from learning what runs on the server.",
    },
    "syn_flood": {
        "title": "SYN Flood (DoS)",
        "severity": "high",
        "what": "sent {syn_in} connection requests (SYN) to {dst} in {window}s, but only "
                "{payload_in} packets carried data — the handshakes are never completed. "
                "This fills the server's connection table and can take the service offline.",
        "why": "Blocking the source protects the server's availability.",
    },
    "anomaly": {
        "title": "Unknown Anomaly",
        "severity": "high",
        "what": "is behaving unlike any normal traffic the model has learned "
                "({pkts_in} packets in {window}s: {udp_in} UDP, {icmp_in} ICMP, "
                "{syn_in} SYN, to {dports} ports). It does not match a known attack "
                "type, so it is treated as a possible new (zero-day) attack.",
        "why": "Blocking a source that behaves this abnormally is the safe default; "
               "review and unblock if it turns out to be legitimate.",
    },
    "rule_overruled": {
        "title": "Rule Alert — Overruled by ML",
        "severity": "info",
        "what": "triggered the fixed '{rule}' rule ({syn_in} SYNs, {dports} ports in "
                "{window}s), but the ML model classifies this as legitimate traffic "
                "({confidence_pct} normal): {payload_in} packets carried real requests "
                "and handshakes complete normally — this looks like heavy but genuine use.",
        "why": None,
    },
}


def explain(kind: str, src: str, dst: str, feats: dict, verdict: dict,
            timeout_s: int, window: float) -> dict:
    t = TEMPLATES[kind]
    conf = verdict.get("confidence")
    stealth_note = ("The rules only look at SYN packets, so this stealth scan would "
                    "have slipped past them. " if feats.get("stealth_in", 0) + feats.get("ack_in", 0)
                    > feats.get("syn_in", 0) else "")
    what = t["what"].format(
        dst=dst, window=int(window), rule=(verdict.get("rule") or "").replace("_", " "),
        confidence_pct=f"{conf:.0%}" if conf is not None else "?",
        stealth_note=stealth_note, **feats)
    if verdict["block"]:
        action = f"Blocked {src} for {max(1, timeout_s // 60)} min. {t['why']}"
    else:
        action = "Not blocked — logged for review. Without the ML layer this would have been a false positive."
    return {"title": t["title"], "severity": t["severity"],
            "explanation": f"Host {src} {what}", "action": action}
