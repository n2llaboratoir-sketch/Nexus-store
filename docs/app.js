'use strict';
const q=id=>document.getElementById(id);
let apps=[],loaded=false,error=false;
const valid=a=>a&&typeof a.id==='string'&&/^[a-z0-9-]+$/.test(a.id)&&typeof a.name==='string'&&['windows','android'].includes(a.platform)&&typeof a.description==='string';
function node(tag,text){const e=document.createElement(tag);e.textContent=text;return e}
function render(){
 const hash=location.hash.slice(1), filter=['windows','android'].includes(hash)?hash:'all';
 const detail=hash.startsWith('app/')?apps.find(a=>a.id===hash.slice(4)):null;
 q('detail').hidden=!detail;
 if(detail){const d=q('detail');d.replaceChildren(node('h2',detail.name),node('p',detail.description),node('p','Plateforme : '+detail.platform),node('p','Version : '+(detail.version||'Non publiée')),node('p','Téléchargement indisponible : validation Nexus Shield non implémentée.'));d.append(node('p','Développeur : '+(detail.developer||'Non renseigné')),node('p','Catégorie : '+(detail.category||'Non renseignée')),node('p','Canal : '+(detail.channel==='beta'?'Bêta':'Stable')),node('p','Taille : '+(Number.isFinite(detail.sizeBytes)?(detail.sizeBytes/1000000).toFixed(2)+' Mo':'Non renseignée')),node('p','SHA-256 fourni par GitHub : '+(detail.sha256||'Non renseigné')),node('p','Antivirus : non analysé · Signature : non vérifiée'));if(typeof detail.releaseUrl==='string'&&/^https:\/\/github\.com\/n2llaboratoir-sketch\/[A-Za-z0-9-]+\/releases\/tag\/[A-Za-z0-9.-]+$/.test(detail.releaseUrl)){const source=node('a','Consulter la release GitHub (source externe)');source.href=detail.releaseUrl;source.rel='noopener noreferrer';d.append(source,node('p',''));}const back=node('a','← Retour au catalogue');back.href='#catalogue';d.append(back);}
 q('heading').textContent=filter==='all'?'Toutes les applications':filter==='windows'?'Applications Windows':'Applications Android';
 document.querySelectorAll('[data-filter]').forEach(e=>e.setAttribute('aria-current',String(e.dataset.filter===filter)));
 const term=q('search').value.toLocaleLowerCase('fr');
 const visible=apps.filter(a=>(filter==='all'||a.platform===filter)&&[a.name,a.description,a.category].join(' ').toLocaleLowerCase('fr').includes(term));
 q('apps').replaceChildren();
 for(const a of visible){const link=node('a','');link.className='app';link.href='#app/'+a.id;link.append(node('h3',a.name),node('p',a.description),node('small',a.platform+' · '+(a.version||'')+' · '+(a.channel==='beta'?'Bêta · ':'')+'Fiche détaillée →'));q('apps').append(link);}
 q('status').textContent=error?'Catalogue indisponible. Réessayez plus tard.':!loaded?'Chargement du catalogue…':hash.startsWith('app/')&&!detail?'Application introuvable.':visible.length?visible.length+' application(s)':apps.length?'Aucun résultat.':'Le catalogue est prêt. Les premières applications seront ajoutées ici.';
 if(detail)q('detail').scrollIntoView();
}
q('search').addEventListener('input',render);window.addEventListener('hashchange',render);
const root=document.documentElement;try{root.dataset.theme=localStorage.getItem('nexus-theme')||(matchMedia('(prefers-color-scheme: light)').matches?'light':'dark')}catch{}
q('theme').addEventListener('click',()=>{root.dataset.theme=root.dataset.theme==='light'?'dark':'light';try{localStorage.setItem('nexus-theme',root.dataset.theme)}catch{}});
render();fetch('catalog.json').then(r=>{if(!r.ok)throw Error();return r.json()}).then(data=>{if(!Array.isArray(data.apps))throw Error();apps=data.apps.filter(valid);loaded=true;render()}).catch(()=>{error=true;render()});