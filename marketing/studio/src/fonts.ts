import { loadFont } from "@remotion/fonts";
import { staticFile } from "remotion";

let fontsPromise: Promise<void> | null = null;

export const ensureFontsLoaded = (): Promise<void> => {
  if (!fontsPromise) {
    fontsPromise = Promise.all([
      loadFont({
        family: "Miranda Sans",
        url: staticFile("fonts/miranda-sans-latin.woff2"),
        weight: "400 700",
        style: "normal",
        format: "woff2",
      }),
      loadFont({
        family: "Miranda Sans",
        url: staticFile("fonts/miranda-sans-latin-ext.woff2"),
        weight: "400 700",
        style: "normal",
        format: "woff2",
      }),
      loadFont({
        family: "JetBrains Mono",
        url: staticFile("fonts/jetbrains-mono-latin.woff2"),
        weight: "400 600",
        style: "normal",
        format: "woff2",
      }),
      loadFont({
        family: "JetBrains Mono",
        url: staticFile("fonts/jetbrains-mono-latin-ext.woff2"),
        weight: "400 600",
        style: "normal",
        format: "woff2",
      }),
    ]).then(() => undefined);
  }
  return fontsPromise;
};
