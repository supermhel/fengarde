import { useEffect, useState } from "react";
import { currentScenario, resetReplay, replayState, setScenario, startReplay, type ScenarioId } from "./adapter";
import { useConsole } from "../store";

const S = {
  en: {
    chip: "Demo", reset: "Reset", replaying: "Replaying", scenario: "Scenario",
    lab: {
      sub: "recorded lab data", replay: "Replay the attack", again: "Replay again", pick: "SSH brute force + DNS volume (recorded)",
      chipTitle: "Recorded from a local lab run. Timestamps are shifted to now, changes are not saved, and the delay between pipeline stages is approximate.",
    },
    "ai-ot": {
      sub: "synthetic input, real pipeline output", flags: "12x faster · stub AI", replay: "Replay the AI-to-OT chain", again: "Replay again", pick: "AI agent to OT (synthetic input, real pipeline)",
      chipTitle: "Synthetic AI-to-OT chain (the evaluation twin's raw records, seed 7). Every alert, incident, graph, evidence package and report was produced by the real WS-2/4/5/8/9/3 code run in-process, not recorded from a live stack. The 60 s between steps is replayed 12x faster, evidence blocks keep the original times. The AI verdicts come from the stub backend (no model). Timestamps are shifted to now, changes are not saved, and the delay between pipeline stages is approximate.",
    },
    keyed: {
      sub: "synthetic input, real pipeline output", flags: "12x faster · stub AI · scope asserted", replay: "Replay the process tree", again: "Replay again", pick: "Key-linked process tree (synthetic input)",
      chipTitle: "Synthetic keyed storyline (the evaluation twin's endpoint_macro_c2, seed 7): Sysmon-shaped process records whose process GUIDs were written by the twin's builder, not captured. Every alert, incident, graph, link and key was produced by the real WS-2/4/5/8/9/3 code run in-process. Scope trust is the shipped default (asserted), so the incident graph's links are key-linked and none is causal. Open an incident and select a link or an edge to see why. Per-alarm reports are not part of this scenario.",
    },
  },
  de: {
    chip: "Demo", reset: "Zurücksetzen", replaying: "Spielt ab", scenario: "Szenario",
    lab: {
      sub: "aufgezeichnete Labordaten", replay: "Angriff abspielen", again: "Erneut abspielen", pick: "SSH-Brute-Force + DNS-Volumen (aufgezeichnet)",
      chipTitle: "Aufzeichnung eines lokalen Laborlaufs. Zeitstempel sind auf jetzt verschoben, Änderungen werden nicht gespeichert, die Verzögerung zwischen den Stufen ist angenähert.",
    },
    "ai-ot": {
      sub: "synthetische Eingabe, echte Pipeline-Ausgabe", flags: "12-fach schneller · Stub-KI", replay: "KI-zu-OT-Kette abspielen", again: "Erneut abspielen", pick: "KI-Agent zu OT (synthetische Eingabe, echte Pipeline)",
      chipTitle: "Synthetische KI-zu-OT-Kette (Rohdaten des Evaluations-Twins, Seed 7). Jeder Alarm, Vorfall, Graph, jedes Beweispaket und jeder Bericht wurde vom echten Code von WS-2/4/5/8/9/3 im selben Prozess erzeugt, nicht an einem Live-Stack aufgezeichnet. Die 60 s zwischen den Schritten laufen 12-fach schneller, die Beweisblöcke behalten die Originalzeiten. Die KI-Urteile stammen vom Stub-Backend (kein Modell). Zeitstempel sind auf jetzt verschoben, Änderungen werden nicht gespeichert, die Verzögerung zwischen den Stufen ist angenähert.",
    },
    keyed: {
      sub: "synthetische Eingabe, echte Pipeline-Ausgabe", flags: "12-fach schneller · Stub-KI · Scope behauptet", replay: "Prozessbaum abspielen", again: "Erneut abspielen", pick: "Prozessbaum mit Schlüsseln (synthetisch)",
      chipTitle: "Synthetische Storyline mit Schlüsseln (endpoint_macro_c2 des Evaluations-Twins, Seed 7): Sysmon-förmige Prozessdatensätze, deren Prozess-GUIDs der Twin-Builder geschrieben hat, nicht aufgezeichnet. Jeder Alarm, Vorfall, Graph, jede Verknüpfung und jeder Schlüssel wurde vom echten Code von WS-2/4/5/8/9/3 im selben Prozess erzeugt. Das Scope-Vertrauen ist die ausgelieferte Voreinstellung (asserted), daher sind die Verknüpfungen key-linked und keine ist kausal. Einen Vorfall öffnen und eine Verknüpfung oder Kante wählen, um den Grund zu sehen. Berichte je Alarm sind nicht Teil dieses Szenarios.",
    },
  },
};

/* Sits in the top bar of the demo build only. The page that embeds the demo can also start the replay
   (postMessage, same origin), and the adapter reports alarms back to it. */
export default function DemoBar() {
  const { lang } = useConsole();
  const [st, setSt] = useState(replayState());
  const [sc, setSc] = useState<ScenarioId>(currentScenario());
  useEffect(() => { const id = setInterval(() => { setSt(replayState()); setSc(currentScenario()); }, 400); return () => clearInterval(id); }, []);
  const s = S[lang];
  const t = s[sc];
  const mmss = (ms: number) => `${Math.floor(ms / 60000)}:${String(Math.floor(ms / 1000) % 60).padStart(2, "0")}`;
  const pick = (id: ScenarioId) => { setScenario(id); setSc(id); setSt(replayState()); };
  return (
    <span className="demo-bar">
      <span className="chip demo" title={t.chipTitle}><b>{s.chip}</b> · {t.sub}{"flags" in t ? ` · ${t.flags}` : ""}</span>
      <select aria-label={s.scenario} value={sc} onChange={(e) => pick(e.target.value as ScenarioId)}>
        <option value="lab">{s.lab.pick}</option>
        <option value="ai-ot">{s["ai-ot"].pick}</option>
        <option value="keyed">{s.keyed.pick}</option>
      </select>
      <button className="btn primary" disabled={st.phase === "replaying"} onClick={() => startReplay()}>
        {st.phase === "replaying" ? `${s.replaying} ${mmss(st.elapsedMs)}` : st.phase === "done" ? t.again : t.replay}
      </button>
      {st.phase !== "idle" && <button className="btn" onClick={() => resetReplay()}>{s.reset}</button>}
    </span>
  );
}
