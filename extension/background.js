// Is It Real extension: right-click menu and toolbar button. Nothing leaves the browser,
// except a picture's web address when you ask to reverse-search it (sent to Google Lens and TinEye).
const MENU = {
  en: {link: "Check this link with Is it real?", sel: "Check this text with Is it real?", img: "Find where this picture came from"},
  es: {link: "Revisar este enlace con ¿Es real?", sel: "Revisar este texto con ¿Es real?", img: "Buscar de dónde viene esta imagen"},
  pt: {link: "Verificar este link com É real?", sel: "Verificar este texto com É real?", img: "Descobrir de onde veio esta imagem"},
  fr: {link: "Vérifier ce lien avec C'est vrai ?", sel: "Vérifier ce texte avec C'est vrai ?", img: "Trouver d'où vient cette image"},
  zh: {link: "用“是真的吗？”检查这个链接", sel: "用“是真的吗？”检查这段文字", img: "查找这张图片的来源"},
};
const code = (navigator.languages || [navigator.language || ""]).map(x => x.toLowerCase().slice(0, 2)).find(x => MENU[x]) || "en";
const L = MENU[code];

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({id: "link", title: L.link, contexts: ["link"]});
  chrome.contextMenus.create({id: "sel", title: L.sel, contexts: ["selection"]});
  chrome.contextMenus.create({id: "img", title: L.img, contexts: ["image"]});
});

async function openChecker(text) {
  if (text) await chrome.storage.session.set({pending: String(text).slice(0, 20000)});
  await chrome.tabs.create({url: chrome.runtime.getURL("checker.html")});
}

// reverse image search: both services take a picture's web address directly
async function reverseSearch(src, tab) {
  if (!/^https?:\/\//i.test(src || "")) return;   // data: and blob: pictures have no address to search
  const u = encodeURIComponent(src);
  const at = tab && tab.index >= 0 ? tab.index + 1 : undefined;
  await chrome.tabs.create({url: `https://lens.google.com/uploadbyurl?url=${u}`, index: at});
  await chrome.tabs.create({url: `https://tineye.com/search?url=${u}`, index: at === undefined ? undefined : at + 1, active: false});
}

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === "link") openChecker(info.linkUrl);
  if (info.menuItemId === "sel") openChecker(info.selectionText);
  if (info.menuItemId === "img") reverseSearch(info.srcUrl, tab);
});
chrome.action.onClicked.addListener(() => openChecker(""));
chrome.runtime.onMessage.addListener(msg => { if (msg && msg.open) openChecker(msg.open); });
