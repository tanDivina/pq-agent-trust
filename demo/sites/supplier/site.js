// Mounts this supplier's assistant. Load with <script type="module" src="site.js">.
import { AssistantMount } from "./js/assistant-mount.js";

if (typeof window !== "undefined") {
  await AssistantMount.start({
    greeting: "I can tell you the price per kg of our 100% cacao paste, our order limits and where we deliver.",
  });
}
