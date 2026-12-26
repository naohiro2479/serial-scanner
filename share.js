// アカウント、暗号化、コードの送受信、共有履歴。コードは端末で暗号化してから送る。
import {initializeApp} from './firebase-app.js';
import {getAuth,GoogleAuthProvider,signInWithPopup,signOut,onAuthStateChanged} from './firebase-auth.js';
import {initializeFirestore,doc,getDoc,setDoc,writeBatch,collection,query,where,orderBy,onSnapshot,serverTimestamp} from './firebase-firestore.js';
import {firebaseConfig} from './firebase-config.js';

const app=initializeApp(firebaseConfig);
const auth=getAuth(app);
const db=initializeFirestore(app,{experimentalAutoDetectLongPolling:true});

/* ---------- 小さな道具 ---------- */
const subtle=crypto.subtle,enc=new TextEncoder(),dec=new TextDecoder();
const b64=u8=>btoa(String.fromCharCode(...u8));
const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const rand=n=>crypto.getRandomValues(new Uint8Array(n));
const ECDH={name:'ECDH',namedCurve:'P-256'};
const ITER=600000;
const HANDLE_RE=/^[a-z0-9_]{3,20}$/;

function h(tag,props,...kids){
  const e=document.createElement(tag);
  for(const [k,v] of Object.entries(props||{})){
    if(k==='class')e.className=v;
    else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);
    else if(v===true)e.setAttribute(k,'');
    else if(v!==false&&v!=null)e.setAttribute(k,v);
  }
  kids.flat().forEach(c=>{if(c!=null&&c!==false)e.append(c.nodeType?c:document.createTextNode(c))});
  return e;
}

/* ---------- 鍵の保管(端末内、取り出せない形式) ---------- */
const idb=()=>new Promise((res,rej)=>{const r=indexedDB.open('serialscan',1);r.onupgradeneeded=()=>r.result.createObjectStore('k');r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error)});
async function idbGet(k){try{const d=await idb();return await new Promise(res=>{const q=d.transaction('k').objectStore('k').get(k);q.onsuccess=()=>res(q.result||null);q.onerror=()=>res(null)})}catch(e){return null}}
async function idbSet(k,v){try{const d=await idb();await new Promise(res=>{const t=d.transaction('k','readwrite');t.objectStore('k').put(v,k);t.oncomplete=res;t.onerror=res})}catch(e){}}
async function idbDel(k){try{const d=await idb();await new Promise(res=>{const t=d.transaction('k','readwrite');t.objectStore('k').delete(k);t.oncomplete=res;t.onerror=res})}catch(e){}}

/* ---------- 暗号 ---------- */
async function passKey(pass,salt){
  const base=await subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveKey']);
  return subtle.deriveKey({name:'PBKDF2',salt,iterations:ITER,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function wrapPrivate(pass,jwk){
  const salt=rand(16),iv=rand(12),k=await passKey(pass,salt);
  const ct=new Uint8Array(await subtle.encrypt({name:'AES-GCM',iv},k,enc.encode(JSON.stringify(jwk))));
  return {salt:b64(salt),iv:b64(iv),ct:b64(ct)};
}
async function unwrapPrivate(pass,blob){
  const k=await passKey(pass,unb64(blob.salt));
  const pt=await subtle.decrypt({name:'AES-GCM',iv:unb64(blob.iv)},k,unb64(blob.ct));
  return JSON.parse(dec.decode(pt));
}
const importPrivate=jwk=>subtle.importKey('jwk',jwk,ECDH,false,['deriveBits']);
async function chatKey(priv,pubJwkStr){
  const pub=await subtle.importKey('jwk',JSON.parse(pubJwkStr),ECDH,false,[]);
  const bits=await subtle.deriveBits({name:'ECDH',public:pub},priv,256);
  const base=await subtle.importKey('raw',bits,'HKDF',false,['deriveKey']);
  return subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:new Uint8Array(0),info:enc.encode('serialscan-chat-v1')},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function seal(key,codes){
  const iv=rand(12);
  const ct=new Uint8Array(await subtle.encrypt({name:'AES-GCM',iv},key,enc.encode(JSON.stringify(codes))));
  return {iv:b64(iv),ct:b64(ct)};
}
async function open(key,m){
  const pt=await subtle.decrypt({name:'AES-GCM',iv:unb64(m.iv)},key,unb64(m.ct));
  return JSON.parse(dec.decode(pt));
}

/* ---------- 状態 ---------- */
const S={user:null,profile:null,priv:null,chats:new Map(),msgs:new Map(),keys:new Map(),unsubChats:null,unsubMsgs:new Map(),shared:new Map()};
const chatIdOf=(a,b)=>[a,b].sort().join('_');
const peerOf=c=>c.members.find(u=>u!==S.user.uid);
const notify=()=>{recomputeShared();window.dispatchEvent(new CustomEvent('share-update'))};
const status=()=>!S.user?'out':!S.profile?'setup':!S.priv?'locked':'ready';

function recomputeShared(){
  S.shared=new Map();
  for(const [cid,list] of S.msgs){
    const chat=S.chats.get(cid);if(!chat)continue;
    const who=chat.handles[peerOf(chat)];
    for(const m of list)if(m.mine)for(const c of m.codes){
      if(!S.shared.has(c))S.shared.set(c,new Set());
      S.shared.get(c).add(who);
    }
  }
}

async function keyFor(chat){
  const peer=peerOf(chat);
  if(S.keys.has(peer))return S.keys.get(peer);
  const hd=await getDoc(doc(db,'handles',chat.handles[peer]));
  if(!hd.exists())throw new Error('相手の情報を取得できません');
  const k=await chatKey(S.priv,hd.data().pub);
  S.keys.set(peer,k);return k;
}

function listenMessages(cid){
  if(S.unsubMsgs.has(cid))return;
  const q=query(collection(db,'chats',cid,'messages'),orderBy('ts'));
  S.unsubMsgs.set(cid,onSnapshot(q,async snap=>{
    const chat=S.chats.get(cid);if(!chat||!S.priv)return;
    let key;try{key=await keyFor(chat)}catch(e){return}
    const out=[];
    for(const d of snap.docs){
      const x=d.data();
      try{out.push({id:d.id,mine:x.from===S.user.uid,ts:x.ts?x.ts.toDate():new Date(),codes:await open(key,x)})}
      catch(e){out.push({id:d.id,mine:x.from===S.user.uid,ts:x.ts?x.ts.toDate():new Date(),codes:[],bad:true})}
    }
    S.msgs.set(cid,out);notify();
  },()=>{}));
}

function startListening(){
  stopListening();
  const q=query(collection(db,'chats'),where('members','array-contains',S.user.uid));
  S.unsubChats=onSnapshot(q,snap=>{
    S.chats=new Map(snap.docs.map(d=>[d.id,d.data()]));
    if(S.priv)S.chats.forEach((_,cid)=>listenMessages(cid));
    notify();
  },()=>{});
}
function stopListening(){
  S.unsubChats&&S.unsubChats();S.unsubChats=null;
  S.unsubMsgs.forEach(u=>u());S.unsubMsgs.clear();
  S.chats=new Map();S.msgs=new Map();S.keys=new Map();S.shared=new Map();
}

onAuthStateChanged(auth,async u=>{
  S.user=u;S.profile=null;S.priv=null;S.loaded=false;stopListening();
  if(u){
    try{
      const p=await getDoc(doc(db,'users',u.uid));
      S.profile=p.exists()?p.data():null;
      if(S.profile)S.priv=await idbGet(u.uid);
    }catch(e){}
    startListening();
  }
  S.loaded=true;
  renderAccount();notify();
});

/* ---------- ダイアログ(D6: 操作は最大2つ、Escで閉じる、閉じたら元の要素へフォーカスが戻る) ---------- */
let dlg=null,seq=0;
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const KIND={info:'お知らせ',success:'完了',warning:'注意',error:'エラー'};
function noticeEl(kind,text){
  return h('div',{class:'notice'+(kind==='info'?'':' notice-'+kind),role:kind==='error'?'alert':'status'},
    h('p',{class:'notice-title'},KIND[kind]),h('p',{},text));
}
const isMain=a=>a.variant==='primary'||a.variant==='danger';
function showDialog(title,nodes,actions,onClose){
  closeDialog();
  const tid='dlg-t-'+(++seq);
  const form=h('form',{class:'stack-6',novalidate:true});
  const bar=h('div',{class:'actions actions-end'});
  let working=false;
  actions.forEach(a=>{
    const b=h('button',{type:isMain(a)?'submit':'button',class:'button'+(a.variant?' button-'+a.variant:'')},a.label);
    if(!isMain(a))b.addEventListener('click',()=>{a.onClick?a.onClick():closeDialog()});
    bar.append(b);
  });
  form.addEventListener('submit',async e=>{
    e.preventDefault();
    const a=actions.find(isMain);if(!a||working)return;
    working=true;form.setAttribute('aria-busy','true');
    try{await a.onClick()}finally{working=false;form.removeAttribute('aria-busy')}
  });
  form.append(h('div',{class:'stack-2'},h('h2',{id:tid},title)),h('div',{class:'stack-4'},nodes),bar);
  const d=h('dialog',{class:'dialog','aria-labelledby':tid},form);
  d.addEventListener('close',()=>{d.remove();if(dlg===d)dlg=null;onClose&&onClose()});
  dlg=d;document.body.append(d);d.showModal();return d;
}
function closeDialog(){if(dlg){const d=dlg;dlg=null;d.close()}}

/* 欄: ラベルは真上、エラーは欄の下に原因と直し方 */
function mkField(label,input,hint){
  const id='f-'+(++seq);input.id=id;input.classList.add('input');
  const err=h('p',{class:'error',id:id+'-e'});
  const ht=hint?h('p',{class:'hint',id:id+'-h'},hint):null;
  input.setAttribute('aria-describedby',(ht?id+'-h ':'')+id+'-e');
  const el=h('div',{class:'field'},h('label',{class:'label',for:id},label),input,ht,err);
  return {el,input,error(msg){err.textContent=msg||'';input.setAttribute('aria-invalid',msg?'true':'false')}};
}
const para=t=>h('p',{},t);

/* ---------- ログイン、初期設定、ロック解除 ---------- */
let pendingSend=null;
function afterReady(){
  if(pendingSend&&status()==='ready'){const c=pendingSend;pendingSend=null;openSend(c)}
}
async function signIn(){
  try{await signInWithPopup(auth,new GoogleAuthProvider());return true}
  catch(e){
    if(e.code!=='auth/popup-closed-by-user'&&e.code!=='auth/cancelled-popup-request')
      window.SerialApp.say('ログインできませんでした。ポップアップを許可して、もう一度お試しください。','err');
    return false;
  }
}

function dialogLogin(){
  showDialog('ログインしますか?',[para('コードを他の人に送るには、Googleアカウントでのログインが必要です。読み取りとコピーは、ログインしなくても使えます。')],[
    {label:'キャンセル',variant:'secondary',onClick:()=>{pendingSend=null;closeDialog()}},
    {label:'Googleアカウントでログインする',variant:'primary',onClick:async()=>{
      if(!await signIn())return;
      for(let i=0;i<40&&!(S.user&&S.loaded);i++)await sleep(100);
      closeDialog();
      if(status()==='ready')afterReady();else if(S.user)needReady();
    }}]);
}

function dialogSetup(){
  const id=mkField('ユーザーID',h('input',{type:'text',autocapitalize:'none',autocomplete:'off',spellcheck:'false',maxlength:20}),'相手があなたを探すためのIDです。半角の英小文字・数字・アンダースコアで3〜20文字。あとから変更できません。');
  const name=mkField('表示名(任意)',h('input',{type:'text',maxlength:30,autocomplete:'nickname'}),'空欄のときは、IDだけが相手に表示されます。');
  const p1=mkField('パスフレーズ',h('input',{type:'password',autocomplete:'new-password'}),'8文字以上。コードの暗号鍵を守ります。');
  const p2=mkField('パスフレーズ(確認)',h('input',{type:'password',autocomplete:'new-password'}));
  const out=h('div',{});
  showDialog('はじめての設定',[
    para('相手に探してもらうためのIDと、コードを暗号化する鍵を守るパスフレーズを決めます。'),
    id.el,name.el,p1.el,p2.el,
    noticeEl('warning','パスフレーズを忘れると、過去の共有履歴は読めなくなります。復旧する方法はありません。'),out],[
    {label:'キャンセル',variant:'secondary'},
    {label:'設定する',variant:'primary',onClick:async()=>{
      out.textContent='';[id,name,p1,p2].forEach(f=>f.error(''));
      const hd=id.input.value.trim().toLowerCase().replace(/^@/,'');
      let first=null;
      const bad=(f,m)=>{f.error(m);first=first||f.input};
      if(!HANDLE_RE.test(hd))bad(id,'IDは、半角の英小文字・数字・アンダースコアで、3〜20文字にしてください。');
      if(p1.input.value.length<8)bad(p1,'パスフレーズは8文字以上にしてください。');
      else if(p1.input.value!==p2.input.value)bad(p2,'確認用のパスフレーズが一致しません。同じものを入力してください。');
      if(first){first.focus();return}
      try{
        if((await getDoc(doc(db,'handles',hd))).exists()){bad(id,'このIDはすでに使われています。別のIDにしてください。');id.input.focus();return}
        const kp=await subtle.generateKey(ECDH,true,['deriveBits']);
        const pub=JSON.stringify(await subtle.exportKey('jwk',kp.publicKey));
        const privJwk=await subtle.exportKey('jwk',kp.privateKey);
        const blob=await wrapPrivate(p1.input.value,privJwk);
        const display=name.input.value.trim()||hd;
        const batch=writeBatch(db);
        batch.set(doc(db,'handles',hd),{uid:S.user.uid,name:display,pub});
        batch.set(doc(db,'users',S.user.uid),{handle:hd,name:display,pub});
        batch.set(doc(db,'users',S.user.uid,'keys','main'),blob);
        await batch.commit();
        S.profile={handle:hd,name:display,pub};
        S.priv=await importPrivate(privJwk);await idbSet(S.user.uid,S.priv);
        startListening();renderAccount();notify();closeDialog();afterReady();
      }catch(e){out.append(noticeEl('error','設定できませんでした。通信を確かめて、もう一度お試しください。'))}
    }}]);
}

function dialogUnlock(){
  const p=mkField('パスフレーズ',h('input',{type:'password',autocomplete:'current-password'}));
  showDialog('ロックを解除する',[para('この端末で初めて使うため、パスフレーズの入力が必要です。'),p.el],[
    {label:'キャンセル',variant:'secondary',onClick:()=>{pendingSend=null;closeDialog()}},
    {label:'ロックを解除する',variant:'primary',onClick:async()=>{
      p.error('');
      if(!p.input.value){p.error('パスフレーズを入力してください。');p.input.focus();return}
      try{
        const blob=(await getDoc(doc(db,'users',S.user.uid,'keys','main'))).data();
        const jwk=await unwrapPrivate(p.input.value,blob);
        S.priv=await importPrivate(jwk);await idbSet(S.user.uid,S.priv);
        S.chats.forEach((_,cid)=>listenMessages(cid));
        renderAccount();notify();closeDialog();afterReady();
      }catch(e){p.error('パスフレーズが違います。登録したパスフレーズを入力してください。');p.input.focus()}
    }}]);
}

function needReady(){
  const st=status();
  if(st==='ready')return true;
  ({out:dialogLogin,setup:dialogSetup,locked:dialogUnlock})[st]();
  return false;
}

/* ---------- コードを送る(確認してから送る) ---------- */
function openSend(codes,prefill=''){
  if(!codes.length)return;
  if(!needReady()){pendingSend=codes;return}
  const id=mkField('送り先のユーザーID',h('input',{type:'text',autocapitalize:'none',autocomplete:'off',spellcheck:'false',value:prefill}),'相手に教えてもらったIDを入力します。「@」は付けても付けなくても構いません。');
  const recent=[...S.chats.values()].sort((a,b)=>(b.last?.toMillis?.()||0)-(a.last?.toMillis?.()||0))
    .map(c=>c.handles[peerOf(c)]).slice(0,5);
  const quick=recent.length?h('div',{class:'stack-2'},h('p',{class:'label'},'最近のやり取り'),
    h('div',{class:'actions'},recent.map(r=>h('button',{type:'button',class:'button button-secondary',onclick:()=>{id.input.value=r;id.input.form.requestSubmit()}},'@'+r)))):null;
  showDialog(`${codes.length}件のコードを共有する`,[id.el,quick],[
    {label:'キャンセル',variant:'secondary'},
    {label:'相手を確認する',variant:'primary',onClick:async()=>{
      id.error('');
      const hd=id.input.value.trim().toLowerCase().replace(/^@/,'');
      if(!HANDLE_RE.test(hd)){id.error('IDの形式が正しくありません。半角の英小文字・数字・アンダースコアで入力してください。');id.input.focus();return}
      if(hd===S.profile.handle){id.error('自分には送れません。相手のIDを入力してください。');id.input.focus();return}
      let snap;
      try{snap=await getDoc(doc(db,'handles',hd))}catch(e){id.error('確認できませんでした。通信を確かめて、もう一度お試しください。');return}
      if(!snap.exists()){id.error('このIDのユーザーは見つかりません。IDを確かめてください。');id.input.focus();return}
      confirmSend(codes,hd,snap.data());
    }}]);
}

function confirmSend(codes,hd,peer){
  const out=h('div',{});
  showDialog(`${peer.name}さんに送りますか?`,[
    h('div',{class:'peer'},h('b',{},peer.name),h('span',{class:'peer-id'},'@'+hd)),
    h('ul',{class:'mini'},codes.map(c=>h('li',{},c))),
    noticeEl('warning','送ったコードは、相手とあなただけが読めます。送ったあとに取り消すことはできません。'),out],[
    {label:'戻る',variant:'secondary',onClick:()=>openSend(codes,hd)},
    {label:`${codes.length}件を送る`,variant:'primary',onClick:async()=>{
      out.textContent='';
      try{await sendCodes(hd,peer,codes);closeDialog();openChat(chatIdOf(S.user.uid,peer.uid))}
      catch(e){out.append(noticeEl('error','送れませんでした。通信を確かめて、もう一度お試しください。'))}
    }}]);
}

async function sendCodes(hd,peer,codes){
  const cid=chatIdOf(S.user.uid,peer.uid);
  const key=await chatKey(S.priv,peer.pub);S.keys.set(peer.uid,key);
  const body=await seal(key,codes);
  const batch=writeBatch(db);
  const members=[S.user.uid,peer.uid].sort();
  batch.set(doc(db,'chats',cid),{
    members,
    handles:{[S.user.uid]:S.profile.handle,[peer.uid]:hd},
    names:{[S.user.uid]:S.profile.name,[peer.uid]:peer.name},
    last:serverTimestamp()});
  batch.set(doc(collection(db,'chats',cid,'messages')),{from:S.user.uid,iv:body.iv,ct:body.ct,ts:serverTimestamp()});
  await batch.commit();
}

/* ---------- 共有履歴(チャット) ---------- */
const fmtTime=d=>new Intl.DateTimeFormat('ja-JP',{hour:'2-digit',minute:'2-digit'}).format(d);
const fmtDay=d=>new Intl.DateTimeFormat('ja-JP',{month:'long',day:'numeric',weekday:'short'}).format(d);
const lastMs=c=>c.last?.toMillis?.()||0;

function openChats(){
  if(!needReady())return;
  const list=h('div',{class:'chat-list'});
  const draw=()=>{
    list.textContent='';
    const chats=[...S.chats.entries()].sort((a,b)=>lastMs(b[1])-lastMs(a[1]));
    if(!chats.length){list.append(para('まだ共有の履歴がありません。コードを選んで「共有する」を押すと、ここに並びます。'));return}
    chats.forEach(([cid,c])=>{
      const p=peerOf(c),msgs=S.msgs.get(cid)||[],last=msgs[msgs.length-1];
      list.append(h('button',{type:'button',class:'chat-row',onclick:()=>openChat(cid)},
        h('span',{class:'avatar','aria-hidden':'true'},(c.names[p]||'?').slice(0,1).toUpperCase()),
        h('span',{class:'who'},h('b',{},c.names[p]),h('span',{class:'sub'},last?`${last.mine?'送信':'受信'} ${last.codes.length}件`:'@'+c.handles[p])),
        h('span',{class:'sub'},last?fmtDay(last.ts):'')));
    });
  };
  draw();
  const onUp=()=>{if(list.isConnected)draw()};
  window.addEventListener('share-update',onUp);
  showDialog('共有履歴',[list],[{label:'閉じる',variant:'secondary'}],()=>window.removeEventListener('share-update',onUp));
}

function openChat(cid){
  const chat=S.chats.get(cid);
  const peer=chat?peerOf(chat):null;
  const title=chat?`${chat.names[peer]}(@${chat.handles[peer]})`:'共有履歴';
  const thread=h('div',{class:'thread',tabindex:'0',role:'region','aria-label':'やり取りの履歴'});
  const draw=()=>{
    thread.textContent='';
    const msgs=S.msgs.get(cid)||[];
    if(!msgs.length){thread.append(para('まだやり取りがありません。'));return}
    let day='';
    msgs.forEach(m=>{
      const d=fmtDay(m.ts);if(d!==day){day=d;thread.append(h('p',{class:'day'},d))}
      let bubble;
      if(m.bad)bubble=h('div',{class:'bubble'},para('このメッセージは読み取れませんでした。'));
      else{
        const fresh=m.codes.filter(c=>!window.SerialApp.has(c));
        const add=!m.mine?h('button',{type:'button',class:'button button-secondary',onclick:()=>{window.SerialApp.addMany(m.codes);draw()}},fresh.length?`一覧に追加する(${fresh.length}件)`:'一覧に追加済み'):null;
        bubble=h('div',{class:'bubble'},h('ul',{},m.codes.map(c=>h('li',{},c))),add);
      }
      thread.append(h('div',{class:'msg '+(m.mine?'me':'you')},
        h('span',{class:'sub'},(m.mine?'送信 ':'受信 ')+fmtTime(m.ts)),bubble));
    });
  };
  draw();
  const onUp=()=>{if(thread.isConnected)draw()};
  window.addEventListener('share-update',onUp);
  showDialog(title,[thread],[
    {label:'履歴の一覧へ戻る',variant:'secondary',onClick:openChats},
    {label:'閉じる',variant:'secondary'}],()=>window.removeEventListener('share-update',onUp));
  requestAnimationFrame(()=>{thread.scrollTop=thread.scrollHeight});
}

/* ---------- ヘッダーのアカウント表示 ---------- */
function renderAccount(){
  const box=document.getElementById('account');if(!box)return;
  box.textContent='';
  const btn=(label,fn)=>h('button',{type:'button',class:'button',onclick:fn},label);
  if(!S.user){box.append(btn('ログイン',()=>dialogLogin()));return}
  box.append(btn('共有履歴',openChats),btn(S.profile?'@'+S.profile.handle:'設定する',menu));
}
function menu(){
  if(status()!=='ready'){needReady();return}
  showDialog('アカウント',[
    h('div',{class:'peer'},h('b',{},S.profile.name),h('span',{class:'peer-id'},'@'+S.profile.handle)),
    para('ログアウトすると、この端末に保存した暗号鍵も消えます。次に使うときは、パスフレーズが必要です。')],[
    {label:'ログアウトする',variant:'secondary',onClick:async()=>{await idbDel(S.user.uid);await signOut(auth);closeDialog()}},
    {label:'閉じる',variant:'secondary'}]);
}

window.Share={
  ready:true,
  openSend,openChats,
  status,
  sharedWith:code=>[...(S.shared.get(code)||[])]
};
window.dispatchEvent(new CustomEvent('share-ready'));
renderAccount();
