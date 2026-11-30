// The account page (id.voronin.app/account): show/hide a password, and mark the section in view
// in the section nav (the brand's vo-toc). The page works without it.
document.querySelectorAll("[data-toggle]").forEach((button) => {
  button.addEventListener("click", () => {
    const input = document.getElementById(button.dataset.toggle);
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    button.setAttribute("aria-pressed", String(show));
    button.setAttribute("aria-label", show ? "Сховати пароль" : "Показати пароль");
  });
});
const links = document.querySelectorAll(".vo-toc a");
const observer = new IntersectionObserver((entries) => {
  entries.forEach((entry) => {
    if (!entry.isIntersecting) return;
    links.forEach((a) => {
      if (a.getAttribute("href") === `#${entry.target.id}`) a.setAttribute("aria-current", "true");
      else a.removeAttribute("aria-current");
    });
  });
}, { rootMargin: "-20% 0px -70% 0px" });
document.querySelectorAll(".vo-section").forEach((section) => observer.observe(section));
