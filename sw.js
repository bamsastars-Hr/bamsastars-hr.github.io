// Basma HR service worker: install + notifications + fast start (app shell from cache, refreshed in the background)
const SHELL='shell',LIB='lib-1';
self.addEventListener('install',e=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil((async()=>{for(const k of await caches.keys())if(k!==SHELL&&k!==LIB)await caches.delete(k);await self.clients.claim()})()));
const root=()=>new URL('./',self.registration.scope).href;
const fresh=async()=>{const r=await fetch(root(),{cache:'no-store'});if(r.ok)await(await caches.open(SHELL)).put(root(),r.clone());return r};
self.addEventListener('fetch',e=>{const q=e.request;if(q.method!=='GET')return;const u=new URL(q.url),b=root();
  if(q.mode==='navigate'&&(u.origin+u.pathname===b||u.origin+u.pathname===b+'index.html')){e.respondWith((async()=>{const c=await(await caches.open(SHELL)).match(b);if(c){e.waitUntil(fresh().catch(()=>{}));return c}return fresh()})());return}
  if((u.origin+u.pathname).startsWith(b)&&/\/(sb\.js|icon-\d+\.png)$/.test(u.pathname)||/^fonts\.(gstatic|googleapis)\.com$/.test(u.hostname))e.respondWith((async()=>{const C=await caches.open(LIB),c=await C.match(q);if(c)return c;const r=await fetch(q);if(r.ok||r.type==='opaque')C.put(q,r.clone());return r})())});
self.addEventListener('push',e=>{let d={};try{d=e.data?e.data.json():{}}catch(_){d={body:e.data&&e.data.text()}}
  e.waitUntil(self.registration.showNotification(d.title||'بسمة HR',{body:d.body||'',tag:d.tag||undefined,renotify:!!d.tag,icon:'icon-192.png',badge:'icon-192.png',dir:'rtl',lang:'ar',data:{url:d.url||'./#msn'}}))});
self.addEventListener('notificationclick',e=>{e.notification.close();const u=new URL(e.notification.data&&e.notification.data.url||'./#msn',self.registration.scope).href;
  e.waitUntil(self.clients.matchAll({type:'window',includeUncontrolled:true}).then(L=>{for(const c of L){if('focus'in c){c.navigate(u).catch(()=>{});return c.focus()}}return self.clients.openWindow(u)}))});
