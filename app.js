const $=id=>document.getElementById(id);
let codes=[],worker=null,autoOn=false,busy=false,timer=null,doneTimer=null;
const sel=new Set();
try{codes=JSON.parse(sessionStorage.getItem('codes')||'[]')}catch(e){}
const save=()=>{try{sessionStorage.setItem('codes',JSON.stringify(codes))}catch(e){}};

/* 通知: 種類を見出しの文字で示す */
const TITLES={info:'お知らせ',ok:'完了',err:'エラー'};
function say(text,kind){
  const k=kind==='ok'||kind==='err'?kind:'info';
  const n=$('status');
  n.hidden=false;
  n.className='notice'+(k==='ok'?' notice-success':k==='err'?' notice-error':'');
  $('status-title').textContent=TITLES[k];
  $('status-text').textContent=text;
}

/* 一覧 */
const copyBase=()=>sel.size?`選択した${sel.size}件をコピーする`:'すべてコピーする';
function refreshSelection(){
  $('selall').textContent=sel.size&&sel.size===codes.length?'選択を解除する':'すべて選択する';
  if(!$('copyall').classList.contains('copied'))$('copylabel').textContent=copyBase();
  document.querySelectorAll('.code-row').forEach(r=>r.classList.toggle('selected',r.querySelector('input').checked));
}
function render(){
  sel.forEach(c=>{if(!codes.includes(c))sel.delete(c)});
  $('cnt').textContent=codes.length;
  $('empty').hidden=codes.length>0;
  $('selall').hidden=!codes.length;
  $('clear').hidden=!codes.length;
  const ul=$('list');ul.textContent='';
  codes.forEach((c,i)=>{
    const li=document.createElement('li');li.className='code-row';
    const label=document.createElement('label');label.className='choice';
    const box=document.createElement('input');box.type='checkbox';box.checked=sel.has(c);box.id='code-'+i;
    box.addEventListener('change',()=>{box.checked?sel.add(c):sel.delete(c);refreshSelection()});
    const txt=document.createElement('span');txt.className='code-text';
    const code=document.createElement('code');code.textContent=c;txt.append(code);
    const who=window.Share?window.Share.sharedWith(c):[];
    if(who.length){const t=document.createElement('span');t.className='tag';t.textContent='共有済み '+who.map(x=>'@'+x).join(' ');txt.append(t)}
    label.append(box,txt);
    const del=document.createElement('button');del.type='button';del.className='button';del.textContent='削除';
    del.setAttribute('aria-label',c+' を削除する');
    del.addEventListener('click',()=>{codes.splice(i,1);save();render();$('list-title').focus()});
    li.append(label,del);ul.append(li);
  });
  refreshSelection();
}
function add(code){
  code=code.toUpperCase().replace(/[\s\u3000]/g,'');
  if(!code||codes.includes(code))return false;
  codes.push(code);save();render();
  if(navigator.vibrate)navigator.vibrate(60);
  return true;
}

/* 読み取り */
function extract(text){
  const re=/^[A-Z0-9]{4,}(?:-[A-Z0-9]{4,})*$/;
  return [...new Set(text.toUpperCase().split(/[\s,;:|]+/).map(s=>s.replace(/[^A-Z0-9-]/g,'').replace(/^-+|-+$/g,'')).filter(s=>re.test(s)&&/\d/.test(s)))];
}
const abs=p=>new URL(p,location.href).href;
async function getWorker(){
  if(worker)return worker;
  say('文字認識の準備をしています。初回だけ数秒かかります。');
  worker=await Tesseract.createWorker('eng',1,{workerPath:abs('worker.min.js'),corePath:abs('.'),langPath:abs('.'),workerBlobURL:false});
  await worker.setParameters({tessedit_char_whitelist:'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-',tessedit_pageseg_mode:'6'});
  return worker;
}
async function scanSource(src){
  let found=[];
  if('BarcodeDetector' in window){
    try{const r=await new BarcodeDetector().detect(src);r.forEach(x=>found.push(...extract(x.rawValue)))}catch(e){}
  }
  if(!found.length){
    const w=await getWorker();
    const {data}=await w.recognize(src);
    found=extract(data.text);
  }
  return found;
}
function frameCanvas(){
  const v=$('v'),w=v.videoWidth,h=v.videoHeight;
  const sx=w*.08,sy=h*.35,sw=w*.84,sh=h*.3;
  const c=document.createElement('canvas');c.width=sw*1.5;c.height=sh*1.5;
  const x=c.getContext('2d');x.filter='grayscale(1) contrast(1.4)';x.drawImage(v,sx,sy,sw,sh,0,0,c.width,c.height);
  return c;
}
async function scanOnce(canvas){
  if(busy)return;busy=true;
  try{
    if(!autoOn)say('読み取っています。');
    const found=await scanSource(canvas||frameCanvas());
    const added=found.filter(add);
    if(!found.length){if(!autoOn)say('コードが見つかりませんでした。ピントと明るさを確かめて、もう一度読み取ってください。','err')}
    else if(added.length)say(`${added.length}件を追加しました: ${added.join(' / ')}`,'ok');
    else if(!autoOn)say('読み取ったコードは、すべて一覧にあります。');
  }catch(e){say('読み取れませんでした。もう一度お試しください。','err')}
  busy=false;
}

$('start').addEventListener('click',async()=>{
  try{
    const s=await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:'environment'},width:{ideal:1920}},audio:false});
    $('v').srcObject=s;await $('v').play();
    $('start').hidden=true;$('idle').hidden=true;
    $('once').hidden=false;$('auto').hidden=false;
    $('once').classList.replace('button-secondary','button-primary');
    $('once').focus();
    say('枠にコードを合わせて、「1回読み取る」を押してください。');
  }catch(e){say('カメラを使えません。ブラウザのカメラの許可を確かめてください。HTTPSのページでのみ使えます。','err')}
});
$('once').addEventListener('click',()=>scanOnce());
$('auto').addEventListener('click',()=>{
  autoOn=!autoOn;
  $('auto').setAttribute('aria-pressed',autoOn);
  $('auto').textContent=autoOn?'連続読み取りを止める':'連続読み取りを始める';
  $('finder').classList.toggle('live',autoOn);
  clearInterval(timer);if(autoOn)timer=setInterval(()=>scanOnce(),1800);
});
$('file').addEventListener('change',async e=>{
  const f=e.target.files[0];if(!f)return;
  try{
    const bmp=await createImageBitmap(f);
    const c=document.createElement('canvas');c.width=bmp.width;c.height=bmp.height;c.getContext('2d').drawImage(bmp,0,0);
    await scanOnce(c);
  }catch(err){say('写真を読み込めませんでした。別の写真でお試しください。','err')}
  e.target.value='';
});

/* 手入力: 送信時に確かめる */
const addmsg=(t,kind)=>{
  const m=$('addmsg');m.textContent=t;
  m.className=kind==='err'?'error':kind==='ok'?'success':'hint';
  $('manual').setAttribute('aria-invalid',kind==='err'?'true':'false');
};
$('addform').addEventListener('submit',e=>{
  e.preventDefault();
  const v=$('manual').value.normalize('NFKC').replace(/[\u2010-\u2015\u2212\u30fc]/g,'-').toUpperCase().replace(/\s/g,'');
  if(!v){addmsg('コードを入力してください。','err');$('manual').focus();return}
  if(codes.includes(v)){addmsg('そのコードはすでに一覧にあります。','err');$('manual').focus();return}
  add(v);$('manual').value='';addmsg(`追加しました: ${v}`,'ok');$('manual').focus();
});

/* 選択、削除、コピー、共有 */
$('selall').addEventListener('click',()=>{
  if(sel.size===codes.length)sel.clear();else codes.forEach(c=>sel.add(c));
  document.querySelectorAll('.code-row input').forEach((b,i)=>{b.checked=sel.has(codes[i])});
  refreshSelection();
});
$('clear').addEventListener('click',()=>$('clear-dialog').showModal());
$('clear-dialog').addEventListener('close',()=>{
  if($('clear-dialog').returnValue==='delete'){codes=[];sel.clear();save();render();say('すべてのコードを削除しました。','ok');$('list-title').focus()}
  $('clear-dialog').returnValue='';
});

function copiedFx(){
  const b=$('copyall');clearTimeout(doneTimer);
  b.classList.remove('copied');void b.offsetWidth;b.classList.add('copied');
  $('copylabel').textContent='コピーしました';
  if(navigator.vibrate)navigator.vibrate(40);
  doneTimer=setTimeout(()=>{b.classList.remove('copied');$('copylabel').textContent=copyBase()},2200);
}
$('copyall').addEventListener('click',async()=>{
  if(!codes.length){say('コピーするコードがありません。コードを読み取るか、手入力で追加してください。','err');return}
  const list=sel.size?codes.filter(c=>sel.has(c)):codes;
  const text=list.join('\n');
  try{
    await navigator.clipboard.writeText(text);
    $('fallback-wrap').hidden=true;copiedFx();say(`${list.length}件をコピーしました。`,'ok');
  }catch(e){
    $('fallback-wrap').hidden=false;const f=$('fallback');f.value=text;f.focus();f.select();
    say('自動でコピーできませんでした。下の欄を長押しして、コピーしてください。','err');
  }
});
$('share').addEventListener('click',()=>{
  if(!sel.size){say('共有するコードを一覧から選んでください。コードの左のチェックボックスで選べます。','err');return}
  if(!window.Share){say('共有機能を読み込めませんでした。ページを読み込み直してください。','err');return}
  window.Share.openSend(codes.filter(c=>sel.has(c)));
});

window.SerialApp={has:c=>codes.includes(c),addMany:list=>{list.forEach(add)},say};
window.addEventListener('share-update',render);
render();
