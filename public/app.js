fetch("/health")
  .then((response) => response.ok ? response.json() : Promise.reject())
  .then((data) => {
    document.title = data.app + " | EFoot King";
  })
  .catch(() => {
    console.warn("The dashboard health check could not be completed.");
  });