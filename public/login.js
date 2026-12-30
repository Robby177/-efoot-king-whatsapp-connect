const form = document.getElementById("login-form");
const errorBox = document.getElementById("login-error");
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  errorBox.textContent = "Signing in…";
  const data = new FormData(form);
  try {
    const response = await fetch("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: data.get("username"), password: data.get("password") })
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Sign in failed.");
    window.location.assign("/");
  } catch (error) {
    errorBox.textContent = error.message || "Unable to sign in. Try again.";
  }
});