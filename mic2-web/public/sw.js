self.addEventListener('push',event=>{
 let data={title:'MIC',body:'Новое уведомление',url:'/',tag:'mic-notification'};
 try{if(event.data)data={...data,...event.data.json()};}catch{}
 event.waitUntil(self.registration.showNotification(data.title,{body:data.body,icon:'/mic-icon-192.png',badge:'/mic-icon-192.png',tag:data.tag,data:{url:data.url},renotify:false}));
});
self.addEventListener('notificationclick',event=>{
 event.notification.close();
 const target=new URL(event.notification.data?.url||'/',self.location.origin).href;
 event.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true}).then(list=>{
  for(const client of list){if(new URL(client.url).origin===self.location.origin)return client.navigate(target).then(c=>c?.focus());}
  return clients.openWindow(target);
 }));
});
