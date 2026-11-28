import "@antropic/component-registry/styles.css";
import { mountGuestApp } from "./runtime.js";

const rootEl = document.getElementById("app");
if (rootEl) {
  void mountGuestApp(rootEl).catch(() => {
    // Error UI is already rendered into #app by mountGuestApp
  });
}
