// Runs before the panel's own code: the demo's API, and what differs inside a docs page.
// The language and theme the address asks for are set in index.html.
import { install } from "./api";

// Inside a page of the docs, Back leaves that page: the demo's screens are not steps of its history.
if (window.parent !== window) history.pushState = history.replaceState.bind(history);

// The password, under the sign-in form each time that screen comes up.
const note = document.querySelector<HTMLTemplateElement>("#demo-note")!;
new MutationObserver(() => {
  const form = document.querySelector(".login-form");
  if (form && !form.querySelector(".demo-note")) form.append(note.content.cloneNode(true));
}).observe(document.getElementById("root")!, { childList: true, subtree: true });

install();
