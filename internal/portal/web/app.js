"use strict";
// Application rendering and actions live in ui/*.vugu and Go, compiled to WASM.
(async () => {
  try {
    if (!globalThis.WebAssembly) throw new Error("This browser does not support WebAssembly");
    const go = new Go();
    const response = await fetch("/portal.wasm", {credentials: "same-origin", signal: AbortSignal.timeout(30000)});
    if (!response.ok) throw new Error("Unable to load the portal application");
    const {instance} = await WebAssembly.instantiateStreaming(response, go.importObject);
    await go.run(instance);
    throw new Error("The application stopped. Reload to reconnect.");
  } catch (error) {
    const root = document.getElementById("vugu_mount_point");
    const message = document.createElement("p");
    message.setAttribute("role", "alert");
    message.textContent = "Portal startup failed. " + error.message;
    const retry = document.createElement("button");
    retry.textContent = "Try again";
    retry.addEventListener("click", () => location.reload());
    root.replaceChildren(message, retry);
  }
})();
