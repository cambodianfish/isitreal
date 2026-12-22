// Is It Real extension: right-click menu and toolbar button. Nothing leaves the browser.
const es = (navigator.language || "").toLowerCase().startsWith("es");
const L = es ? {link: "Revisar este enlace con ¿Es real?", sel: "Revisar este texto con ¿Es real?"}
             : {link: "Check this link with Is it real?", sel: "Check this text with Is it real?"};

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({id: "link", title: L.link, contexts: ["link"]});
  chrome.contextMenus.create({id: "sel", title: L.sel, contexts: ["selection"]});
});

async function openChecker(text) {
  if (text) await chrome.storage.session.set({pending: String(text).slice(0, 20000)});
  await chrome.tabs.create({url: chrome.runtime.getURL("checker.html")});
}

chrome.contextMenus.onClicked.addListener(info => {
  if (info.menuItemId === "link") openChecker(info.linkUrl);
  if (info.menuItemId === "sel") openChecker(info.selectionText);
});
chrome.action.onClicked.addListener(() => openChecker(""));
chrome.runtime.onMessage.addListener(msg => { if (msg && msg.open) openChecker(msg.open); });
