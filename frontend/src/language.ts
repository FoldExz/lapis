import { indonesian } from "./messages";

export type Language = "id" | "en";
export function savedLanguage(): Language {
  try { return localStorage.getItem("lapis-language") === "en" ? "en" : "id"; }
  catch { return "id"; }
}

let active = savedLanguage();
export function setLanguageContext(language: Language) {
  active = language;
}
export function tr(message: string) {
  return active === "id" ? indonesian[message] ?? message : message;
}
