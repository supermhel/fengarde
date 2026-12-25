// Strings of the related-incidents list on an incident (owner decision 2026-12-25).
// The link is named by what it is, a shared alert, never as a cause.
import type { RelatedCut } from "../data/api";

const en = {
  title: "Related incidents",
  linked: "linked by a shared alert",
  via: (entity: string) => `through ${entity}`,
  shared: (n: number) => `${n} shared alert${n === 1 ? "" : "s"}`,
  none: "No other incident shares an alert with this one, as far as the stored data shows.",
  noneFound: "None found, but some may be missing:",
  hint: "Worked out when the incident was opened. A shared alert is no proof of a common origin, and it does not change the severity.",
  incomplete: "This list may be incomplete:",
  cut: {
    max_incidents: "more incidents are related than are shown.",
    max_searches: "the chain of related incidents is longer than the search follows.",
    max_alerts: "these incidents have more alerts than the search looks at.",
    max_time: "the search ran out of time, or too many people opened incidents at once. Open the incident again to retry.",
    member_list_cut: "one of these incidents lost alerts that were not surely recorded, and a shared one may be among them.",
    unrecorded_incidents: "another incident of the same period lost alerts that were not surely recorded, and a shared one may be among them.",
    member_list_aged: "an incident spans a long time, so its oldest alerts have probably left its list, and a shared one may be among them.",
  } as Record<RelatedCut, string>,
  unavailable: "Related incidents could not be read",
};

const de: typeof en = {
  title: "Verwandte Vorfälle",
  linked: "durch einen gemeinsamen Alarm verknüpft",
  via: (entity: string) => `über ${entity}`,
  shared: (n: number) => `${n} gemeinsame${n === 1 ? "r Alarm" : " Alarme"}`,
  none: "Kein anderer Vorfall teilt einen Alarm mit diesem, soweit die gespeicherten Daten es zeigen.",
  noneFound: "Keine gefunden, es können aber welche fehlen:",
  hint: "Beim Öffnen des Vorfalls ermittelt. Ein gemeinsamer Alarm beweist keinen gemeinsamen Ursprung und ändert die Schwere nicht.",
  incomplete: "Diese Liste kann unvollständig sein:",
  cut: {
    max_incidents: "Es sind mehr Vorfälle verwandt, als gezeigt werden.",
    max_searches: "Die Kette verwandter Vorfälle ist länger, als die Suche ihr folgt.",
    max_alerts: "Diese Vorfälle haben mehr Alarme, als die Suche ansieht.",
    max_time: "Die Zeit für die Suche ist abgelaufen, oder zu viele Personen haben gleichzeitig Vorfälle geöffnet. Den Vorfall noch einmal öffnen.",
    member_list_cut: "Einer dieser Vorfälle hat Alarme verloren, die nicht sicher aufgezeichnet sind. Ein gemeinsamer kann darunter sein.",
    unrecorded_incidents: "Ein anderer Vorfall aus demselben Zeitraum hat Alarme verloren, die nicht sicher aufgezeichnet sind. Ein gemeinsamer kann darunter sein.",
    member_list_aged: "Ein Vorfall reicht über lange Zeit. Seine ältesten Alarme sind wahrscheinlich nicht mehr in der Liste, ein gemeinsamer kann darunter sein.",
  },
  unavailable: "Verwandte Vorfälle konnten nicht gelesen werden",
};

export const R = { en, de };
