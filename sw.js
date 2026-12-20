/* Guarda o app no celular para abrir mesmo sem internet e mostra os avisos dos lembretes. */
const C='diario-v2';
self.addEventListener('install',e=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('fetch',e=>{if(e.request.method!=='GET'||new URL(e.request.url).origin!==location.origin)return;
 e.respondWith(fetch(e.request).then(r=>{const k=r.clone();caches.open(C).then(c=>c.put(e.request,k));return r}).catch(()=>caches.match(e.request)))});
self.addEventListener('push',e=>{let m={};try{m=e.data.json()}catch(x){m={title:'Lembrete',body:e.data?e.data.text():''}}
 e.waitUntil(self.registration.showNotification(m.title||'Lembrete',{body:m.body||'',icon:'icon-192.png',tag:m.tag||undefined,renotify:true,vibrate:[300,150,300,150,300],requireInteraction:true,data:{url:'./#lembretes'}}))});
self.addEventListener('notificationclick',e=>{e.notification.close();
 e.waitUntil(self.clients.matchAll({type:'window',includeUncontrolled:true}).then(cs=>{for(const c of cs){if('focus'in c)return c.focus()}return self.clients.openWindow(e.notification.data&&e.notification.data.url||'./')}))});
