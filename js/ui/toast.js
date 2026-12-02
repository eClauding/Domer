export function toast(container, message, type = "", timeout = 2400) {
  if (!container) return;
  const node = document.createElement("div");
  node.className = "toast " + (type || "");
  node.textContent = String(message == null ? "" : message);
  container.appendChild(node);
  const remove = () => {
    if (node.parentNode) node.parentNode.removeChild(node);
  };
  node.addEventListener("click", remove);
  setTimeout(remove, Math.max(700, Number(timeout) || 2400));
}
