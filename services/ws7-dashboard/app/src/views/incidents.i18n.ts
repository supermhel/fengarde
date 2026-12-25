// Strings of the related-incidents list on an incident (owner decision 2026-12-25).
// The link is named by what it is, a shared alert, never as a cause.
import type { RelatedCut } from "../data/api";

const en = {
  title: "Related incidents",
  linked: "linked by a shared alert",
  via: (entity: string) => `through ${entity}`,
  shared: (n: number) => `${n} shared alert${n === 1 ? "" : "s"}`,
  none: "No other incident lists an alert of this one. An incident that has dropped the shared alert from its list is not found.",
  noneFound: "None found, but some may be missing:",
  hint: "Worked out when the incident was opened. A shared alert is no proof of a common origin, and it does not change the severity. An incident that has dropped the shared alert from its list is not found.",
  incomplete: "This list may be incomplete:",
  cut: {
    max_incidents: "more incidents are related than are shown.",
    max_searches: "the chain of related incidents is longer than the search follows.",
    member_list_cut: "the alert list of an incident was cut, so a shared alert may be missing.",
    member_list_aged: "an incident spans a long time, so its oldest alerts have probably left its list, and a shared one may be among them.",
  } as Record<RelatedCut, string>,
  unavailable: "Related incidents could not be read",
};

const de: typeof en = {
  title: "Verwandte Vorfälle",
  linked: "durch einen gemeinsamen Alarm verknüpft",
  via: (entity: string) => `über ${entity}`,
  shared: (n: number) => `${n} gemeinsame${n === 1 ? "r Alarm" : " Alarme"}`,
  none: "Kein anderer Vorfall führt einen Alarm von diesem. Ein Vorfall, der den gemeinsamen Alarm aus seiner Liste entfernt hat, wird nicht gefunden.",
  noneFound: "Keine gefunden, es können aber welche fehlen:",
  hint: "Beim Öffnen des Vorfalls ermittelt. Ein gemeinsamer Alarm beweist keinen gemeinsamen Ursprung und ändert die Schwere nicht. Ein Vorfall, der den gemeinsamen Alarm aus seiner Liste entfernt hat, wird nicht gefunden.",
  incomplete: "Diese Liste kann unvollständig sein:",
  cut: {
    max_incidents: "Es sind mehr Vorfälle verwandt, als gezeigt werden.",
    max_searches: "Die Kette verwandter Vorfälle ist länger, als die Suche ihr folgt.",
    member_list_cut: "Die Alarmliste eines Vorfalls wurde gekürzt, ein gemeinsamer Alarm kann darin fehlen.",
    member_list_aged: "Ein Vorfall reicht über lange Zeit. Seine ältesten Alarme sind wahrscheinlich nicht mehr in der Liste, ein gemeinsamer kann darunter sein.",
  },
  unavailable: "Verwandte Vorfälle konnten nicht gelesen werden",
};

export const R = { en, de };
