// Strings of the related-incidents list on an incident (owner decision 2026-12-25).
// The link is named by what it is, a shared alert, never as a cause.
import type { RelatedCut } from "../data/api";

const en = {
  title: "Related incidents",
  linked: "linked by a shared alert",
  via: (entity: string) => `through ${entity}`,
  shared: (n: number) => `${n} shared alert${n === 1 ? "" : "s"}`,
  none: "No other incident shares an alert with this one.",
  noneFound: "None found, but the search was cut:",
  hint: "Worked out when the incident was opened. A shared alert is no proof of a common origin, and it does not change the severity.",
  incomplete: "This list may be incomplete:",
  cut: {
    max_incidents: "more incidents are related than are shown.",
    max_searches: "the chain of related incidents is longer than the search follows.",
    member_list_cut: "the alert list of an incident was cut, so a shared alert may be missing.",
  } as Record<RelatedCut, string>,
  unavailable: "Related incidents could not be read",
};

const de: typeof en = {
  title: "Verwandte Vorfälle",
  linked: "durch einen gemeinsamen Alarm verknüpft",
  via: (entity: string) => `über ${entity}`,
  shared: (n: number) => `${n} gemeinsame${n === 1 ? "r Alarm" : " Alarme"}`,
  none: "Kein anderer Vorfall teilt einen Alarm mit diesem.",
  noneFound: "Keine gefunden, aber die Suche wurde begrenzt:",
  hint: "Beim Öffnen des Vorfalls ermittelt. Ein gemeinsamer Alarm beweist keinen gemeinsamen Ursprung und ändert die Schwere nicht.",
  incomplete: "Diese Liste kann unvollständig sein:",
  cut: {
    max_incidents: "Es sind mehr Vorfälle verwandt, als gezeigt werden.",
    max_searches: "Die Kette verwandter Vorfälle ist länger, als die Suche ihr folgt.",
    member_list_cut: "Die Alarmliste eines Vorfalls wurde gekürzt, ein gemeinsamer Alarm kann darin fehlen.",
  },
  unavailable: "Verwandte Vorfälle konnten nicht gelesen werden",
};

export const R = { en, de };
