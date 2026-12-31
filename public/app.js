async function refreshMessengerStatus() {
  try {
    const response = await fetch("/messenger/status", { cache: "no-store" });
    if (!response.ok) throw new Error("Status unavailable");
    const data = await response.json();
    document.getElementById("page-status").textContent = data.pageId === "configured" ? "Configured" : "Not connected";
    document.getElementById("webhook-status").textContent = "Route ready";
    document.getElementById("reply-status").textContent = data.autoReplyEnabled ? "Configured" : "Default reply";
    document.getElementById("connection-label").textContent = data.configured ? "Configured" : "Needs setup";
    document.getElementById("callback-url").textContent = window.location.origin + data.webhookUrl;
  } catch (error) {
    ["page-status", "webhook-status", "reply-status"].forEach(id => document.getElementById(id).textContent = "Unavailable");
    document.getElementById("connection-label").textContent = "Unavailable";
  }
}
refreshMessengerStatus();
document.getElementById("logout-button")?.addEventListener("click", async () => {
  await fetch("/auth/logout", { method: "POST" });
  window.location.assign("/login");
});