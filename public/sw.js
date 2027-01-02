self.addEventListener('install',e=>{self.skipWaiting()});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.map(k=>caches.delete(k)))).then(()=>clients.claim()))});
self.addEventListener('fetch',e=>{
  const url=new URL(e.request.url);
  const fresh=e.request.mode==='navigate'||url.pathname==='/'||url.pathname.endsWith('.html')||url.pathname==='/sw.js';
  e.respondWith(fetch(e.request,fresh?{cache:'no-store'}:undefined).catch(()=>caches.match(e.request)));
});
