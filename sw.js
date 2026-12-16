"use strict";
// Empfängt Kursalarme als Push, auch bei geschlossener App. Speichert nichts und greift nicht in Abrufe der Seite ein.
addEventListener("install", () => skipWaiting());
addEventListener("activate", ev => ev.waitUntil(clients.claim()));

addEventListener("push", ev => {
  let m = {};
  try { m = ev.data.json(); } catch (e) {}
  ev.waitUntil(registration.showNotification(m.title || "Kursalarm", { body: m.body || "Öffne die Depot-App.", icon: "icon-180.png", lang: "de" }));
});

addEventListener("notificationclick", ev => {
  ev.notification.close();
  ev.waitUntil(clients.matchAll({ type: "window", includeUncontrolled: true })
    .then(list => list.length ? list[0].focus() : clients.openWindow("./")));
});
