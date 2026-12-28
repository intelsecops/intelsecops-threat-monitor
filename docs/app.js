'use strict';
{
const STALE_MIN=45, POLL_MS=5*60*1000, STALE_EXEC_MIN=90;  // E3: execução com mais de 90 min = dados desatualizados (coleta a cada 30 min)
let D=null,C=null,cur='overview';
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const TZ={timeZone:'America/Sao_Paulo'};
const parseD=s=>new Date(/^\d{4}-\d{2}-\d{2}$/.test(s)?s+'T12:00:00Z':String(s).replace(' ','T')+(/[zZ]|[+-]\d\d:?\d\d$/.test(s)?'':'Z'));
const fdt=s=>{if(!s)return 'N/D';const d=parseD(s);return isNaN(d)?esc(s):d.toLocaleString('pt-BR',{...TZ,day:'2-digit',month:'2-digit',year:'numeric',hour:/T|:/.test(s)?'2-digit':undefined,minute:/T|:/.test(s)?'2-digit':undefined})};
const ageDays=s=>{if(!s)return Infinity;return (Date.now()-parseD(s))/864e5};
const ageTxt=s=>{if(!s)return '—';const m=(Date.now()-parseD(s))/6e4;if(m<1)return 'agora';if(m<60)return 'há '+Math.round(m)+' min';if(m<48*60)return 'há '+(m/60).toFixed(m<600?1:0).replace('.',',')+' h';return 'há '+Math.round(m/1440)+' dias'};
const dayBRT=d=>d.toLocaleDateString('sv-SE',TZ);
const pr=p=>`<span class="tag p${esc(p)}">${esc(p)}</span>`;
const pb=p=>`<span class="pb ${esc(p)}"${PV()==='v1'&&PDESC[p]?` title="${PDESC[p]}"`:''}>${esc(p)}</span>`;
const stTag=s=>`<span class="tag ${esc(s)}">${esc(s)}</span>`;
const toast=m=>{const t=$('toast');t.textContent=m;t.style.display='block';clearTimeout(toast.h);toast.h=setTimeout(()=>t.style.display='none',4200)};
const copy=async(s,m)=>{try{await navigator.clipboard.writeText(s);toast(m||'Copiado')}catch(e){openD('Copiar manualmente','',`<pre class="pre-wrap">${esc(s)}</pre>`)}};

// só http/https viram link; qualquer outro esquema vira texto
const safeUrl=u=>{if(typeof u!=='string'||!u.trim())return null;try{const x=new URL(u.trim());return (x.protocol==='https:'||x.protocol==='http:')&&x.hostname?x.href:null}catch(e){return null}};
const aExt=(u,label,extra)=>{const s=safeUrl(u);return s?`<a href="${esc(s)}" target="_blank" rel="noopener noreferrer"${extra||''}>${esc(label??s)}</a>`:(u?`<span class="note">${esc(label??u)} (link bloqueado)</span>`:'—')};

// neutraliza fórmulas no CSV (=, +, -, @, tab, CR no início da célula)
const csvCell=c=>{let s=String(c??'');if(/^[=+\-@\t\r]/.test(s))s="'"+s;return '"'+s.replace(/"/g,'""')+'"'};
const csvStr=rows=>rows.map(r=>r.map(csvCell).join(',')).join('\r\n');
const download=(name,txt)=>{try{const a=document.createElement('a');a.href=URL.createObjectURL(new Blob(['\ufeff'+txt],{type:'text/csv'}));a.download=name;document.body.appendChild(a);a.click();a.remove();toast('CSV gerado')}catch(e){copy(txt,'CSV copiado')}};

const defang=(v,t)=>{v=String(v??'');if(/sha|md5|hash/i.test(t||''))return v;return v.replace(/^http/i,'hxxp').replace(/\./g,'[.]')};
// barras legadas: largura via CSSOM (a CSP bloqueia atributos style)
const barList=(pairs,color)=>{const m=Math.max(1,...pairs.map(p=>p[1]));return pairs.length?pairs.map(([k,n])=>`<div class="bar"><span>${esc(k)}</span><i data-w="${(n/m*100).toFixed(1)}" data-c="${esc(color||'')}"></i><b>${esc(n)}</b></div>`).join(''):'<p class="note">Sem dados para o filtro ou fonte indisponível.</p>'};
const applyBars=()=>{document.querySelectorAll('.bar i[data-w]').forEach(i=>{i.style.width=i.dataset.w+'%';if(i.dataset.c)i.style.background=i.dataset.c;i.removeAttribute('data-w')});
 document.querySelectorAll('[data-wp]').forEach(i=>{i.style.width=i.dataset.wp+'%';i.removeAttribute('data-wp')});
 document.querySelectorAll('[data-hp]').forEach(i=>{i.style.height=i.dataset.hp+'%';i.removeAttribute('data-hp')})};
const countBy=(arr,f)=>{const c={};arr.forEach(o=>[].concat(f(o)).forEach(k=>{if(k)c[k]=(c[k]||0)+1}));return Object.entries(c).sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0]))};
const PR={P1:1,P2:2,P3:3,P4:4};

// Sprint 03 E2: o limite de atraso respeita a frequência própria da fonte (ex.: EPSS diário), quando informada
const staleLim=s=>s&&s.interval_min?Math.max(STALE_MIN,s.interval_min*2+15):STALE_MIN;
const effSt=s=>{if(!s)return 'UNAVAILABLE';if(['LIVE','EMPTY','DEGRADED'].includes(s.status)&&s.fetched_at&&(Date.now()-new Date(s.fetched_at))/6e4>staleLim(s))return 'STALE';return s.status};
const ST_PT={LIVE:['em dia','st-ok'],STALE:['atrasada','st-late'],UNAVAILABLE:['indisponível','st-off'],SUSPENDED:['suspensa','st-susp'],EMPTY:['sem itens','st-ok'],DEGRADED:['qualidade parcial','st-late']};
const stPill=s=>{const e=effSt(s);const [t,c]=(e==='LIVE'&&s&&s.origin)?['gravada','st-late']:ST_PT[e]||[e,'st-off'];return `<span class="st ${c}">${esc(t)}</span>`};
const srcLine=(...names)=>names.map(n=>{const s=D.sources[n];return `${esc(n)} ${stTag(effSt(s))}${s&&s.fetched_at?' '+fdt(s.fetched_at):''}`}).join(' · ');
const modes=()=>(D&&D.public_policy&&D.public_policy.modes)||{};
const groupSuspended=names=>names.length>0&&names.every(n=>(modes()[n]||'suspended')==='suspended');
const NEWS_SRCS=()=>Object.keys(D.sources).filter(n=>/aviso|not[íi]cia|psirt|nacional/i.test(((D.sources[n]||{}).category||'')));
const IOC_SRCS=()=>Object.keys(D.sources||{}).filter(n=>/^ioc/i.test(((D.sources[n]||{}).category||'')));
const RW_SRC=()=>Object.keys(D.sources||{}).find(n=>/ransomware/i.test(((D.sources[n]||{}).category||'')));
const RW_OFF=()=>{const n=RW_SRC();return !n||(modes()[n]||'suspended')==='suspended'};
const suspBox=what=>`<div class="suspended"><b>Indisponível:</b> ${esc(what)}. Temporariamente fora de operação.</div>`;
const store={get(k,d){try{const v=sessionStorage.getItem(k);return v?JSON.parse(v):d}catch(e){return d}},set(k,v){try{sessionStorage.setItem(k,JSON.stringify(v))}catch(e){}}};

// watchlist local
let watch;try{watch=JSON.parse(localStorage.getItem('iso_watch2'))}catch(e){}
const saveW=()=>{try{localStorage.setItem('iso_watch2',JSON.stringify(watch))}catch(e){}};
const txtV=v=>[v.vendor,v.product,v.name,v.desc,...(v.watch||[])].join(' ').toLowerCase();
const vHit=(v,t)=>(v.watch||[]).includes(t)||txtV(v).includes(t.toLowerCase());
const nHit=(n,t)=>(n.watch||[]).includes(t)||(n.title||'').toLowerCase().includes(t.toLowerCase());

// ---------------- estado dos filtros (preservado entre módulos e recargas da aba) ----------------
const DEF={p:7,t:'',v:'',prios:[],base:'any',sev:'all'};
const saved=store.get('iso_ui',{});
const F={p:saved.p??DEF.p,t:saved.t??DEF.t,v:saved.v??DEF.v,prios:new Set(saved.prios||[])};
const VF={base:saved.base??DEF.base,sev:saved.sev??(saved.cvss9?'crit':DEF.sev),rem:saved.rem??'',sort:{k:null,d:1}};
const LF={sev:'all',rec:'pub',open:store.get('iso_latest_open',true)};   // filtro local do componente Últimas CVEs
const saveF=()=>store.set('iso_ui',{p:F.p,t:F.t,v:F.v,prios:[...F.prios],base:VF.base,sev:VF.sev});
const inP=d=>F.p>=9999||ageDays(d)<=F.p;            // mesma regra da RC2.1 para todos os recortes
const techOk=v=>!F.t||vHit(v,F.t);
const NOVENDOR='Fabricante não informado';
const venKey=v=>v.vendor||NOVENDOR;
const venOk=v=>!F.v||venKey(v)===F.v;
const prioOk=p=>!F.prios.size||F.prios.has(p);
const PERIODS=[[1,'24 h'],[3,'72 h'],[7,'7 dias'],[30,'30 dias'],[9999,'Tudo']];
const perTxt=()=>(PERIODS.find(x=>x[0]===F.p)||[0,F.p+' dias'])[1];
const BASES={any:'Entrada no KEV ou publicação',kev:'Entrada no KEV',pub:'Publicação (NVD)'};
// gravidade pela faixa CVSS v3; CVSS ausente nunca vira zero
const SEVS={all:'Todas',crit:'Crítica (CVSS ≥ 9)',high:'Alta',medlow:'Média/baixa',none:'Aguardando avaliação'};
const sevOf=o=>o.cvss==null?'none':o.cvss>=9?'crit':o.cvss>=7?'high':o.cvss>=4?'med':'low';
const sevOk=(o,s)=>!s||s==='all'||(s==='medlow'?['med','low'].includes(sevOf(o)):sevOf(o)===s);
const SEV_PT={crit:'Crítica',high:'Alta',med:'Média',low:'Baixa',none:'Aguardando avaliação'};

// recorte de vulnerabilidades: usado pela tabela, pelos indicadores, pelos componentes e pelo CSV
const dateOk=(v,base)=>base==='kev'?(!!v.kev&&inP(v.kev)):base==='pub'?(!!v.pub&&inP(v.pub)):inP(v.kev||v.pub);
const minTxt=m=>m==null?'—':m<60?`${Math.round(m)} min`:`${Math.floor(m/60)} h${Math.round(m%60)?' '+Math.round(m%60)+' min':''}`;
const essAtrasadas=()=>{const vf=ST&&ST.vuln_freshness,E=vf&&vf.essential;if(!E||typeof E!=='object')return[];const now=Date.now();return['CISA KEV','NIST NVD'].map(fonte=>{const e=E[fonte];if(!e||e.missing)return{fonte,ausente:true,limite:e&&e.limit_min};if(e.suspended)return null;const t=e.last_success?Date.parse(e.last_success):NaN,idade=isNaN(t)?null:(now-t)/60000;return{fonte,idade,limite:e.limit_min}}).filter(x=>x&&(x.ausente||x.idade==null||(x.limite&&x.idade>x.limite)))};
const REM_ON=()=>!!(D&&D.presentation&&D.presentation.remediacao);
const remOk=(v,r)=>!r||!REM_ON()||(r==='sem_dados'?!v.rem:!!(v.rem&&(v.rem.status||[]).includes(r)));
const vulnRows=(o={})=>{const base=o.base??VF.base,sev=o.sev??VF.sev,prios=o.prios??F.prios,rem=o.rem??VF.rem;
 return D.vulns.filter(v=>dateOk(v,base)&&techOk(v)&&venOk(v)&&(!prios.size||prios.has(v.prio))&&sevOk(v,sev)&&remOk(v,rem))};
// desempate documentado: prioridade ↑, entrada no KEV ↓ (sem KEV por último), EPSS ↓ (sem EPSS por último), CVE ↑
// Uso em ransomware só quando o CISA KEV informa exatamente "Known" (knownRansomwareCampaignUse).
// "Unknown", ausência, vazio e qualquer outro valor NÃO contam. Mesma regra do backend (pipeline/prioridade_v1.py).
const rwKnown=v=>!!v&&v.ransomware==='Known';
const prioCmp=(a,b)=>PR[a.prio]-PR[b.prio]||String(b.kev||'').localeCompare(String(a.kev||''))||(b.epss??-1)-(a.epss??-1)||a.cve.localeCompare(b.cve);
// Últimas CVEs: publicação ↓, CVE ↓
const pubCmp=(a,b)=>String(b.pub||'').localeCompare(String(a.pub||''))||b.cve.localeCompare(a.cve);
const KPI={
 p1:{label:'P1 no KEV',preset:{base:'kev',prios:['P1'],sev:'all'},base:'data de entrada no KEV',src:'CISA KEV',rows:()=>vulnRows({base:'kev',prios:new Set(['P1']),sev:'all'})},
 kev:{label:'Adições ao KEV',preset:{base:'kev',prios:[],sev:'all'},base:'data de entrada no KEV',src:'CISA KEV',rows:()=>vulnRows({base:'kev',prios:new Set(),sev:'all'})},
 crit:{label:'Vulnerabilidades críticas',preset:{base:'pub',prios:[],sev:'crit'},base:'data de publicação no NVD',src:'NIST NVD',rows:()=>vulnRows({base:'pub',prios:new Set(),sev:'crit'})}
};
const ADV='CISA Advisories';
const advRows=()=>D.news.filter(n=>n._src===ADV&&inP(n.date)&&(!F.t||nHit(n,F.t)));
// estado de uma fonte para exibir contagem: nunca trocar indisponível por zero
const srcAvail=name=>{const s=D.sources[name];if(!s)return {ok:false,txt:'indisponível'};if((modes()[name]||'')==='suspended'||s.status==='SUSPENDED')return {ok:false,txt:'suspenso'};if(!s.fetched_at)return {ok:false,txt:s.status==='UNAVAILABLE'&&waitingFirst(s)?'aguardando coleta':'indisponível'};return {ok:true}};

// ---------------- ícones (SVG em linha; a CSP permite atributos de apresentação) ----------------
const ICON={
 overview:'M3.5 11 12 4l8.5 7M6 9.5V20h4.5v-5.5h3V20H18V9.5',
 grid:'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
 brief:'M6 3h9l3 3v15H6zM9 9h6M9 13h6M9 17h4',
 vulns:'M12 3 2.5 8 12 13l9.5-5zM2.5 12.5 12 17.5l9.5-5M2.5 16.5 12 21.5l9.5-5',
 shield:'M12 3 4 6v6c0 4.5 3.4 8.4 8 9 4.6-.6 8-4.5 8-9V6zM12 8v5M12 16v.5',
 ransom:'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM12 8v5M12 16v.01',
 actors:'M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM2.5 20a6.5 6.5 0 0 1 13 0M16 4.3a3.5 3.5 0 0 1 0 6.4M18 14a6.5 6.5 0 0 1 3.5 6',
 iocs:'M12 9.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM5 3.5a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM19 3.5a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM5 16.5a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM19 16.5a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM6.5 6.8l3.7 3.5M17.5 6.8l-3.7 3.5M6.5 17.2l3.7-3.5M17.5 17.2l-3.7-3.5',
 brasil:'M9 3.5l4 1.5 3-.5 1.5 2.5 3 1-.5 3.5-2.5 2-1 3.5-3 2.5-2 1.5-1.5-2 .5-3-2.5-2.5L4 12l-.5-3L6 6.5z',
 watch:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10zM12 11a1 1 0 1 0 0 2 1 1 0 0 0 0-2z',
 hunt:'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4',
 sources:'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3',
 alert:'M12 3.5 2.5 20h19zM12 10v4.5M12 17.2v.3',
 layers:'M12 3 2.5 8 12 13l9.5-5zM2.5 12.5 12 17.5l9.5-5M2.5 16.5 12 21.5l9.5-5',
 bug:'M9 7.5a3 3 0 0 1 6 0M8 9.5h8V15a4 4 0 0 1-8 0zM12 11.5V19M3.5 13H8M16 13h4.5M5 8.5l3 2M19 8.5l-3 2M5 19l3-2M19 19l-3-2',
 megaphone:'M3 10v4h3.5L13 18V6l-6.5 4zM16.5 9a4 4 0 0 1 0 6M19 6.5a7.5 7.5 0 0 1 0 11',
 refresh:'M20 11a8 8 0 0 0-14.6-4.5L4 8M4 4v4h4M4 13a8 8 0 0 0 14.6 4.5L20 16M20 20v-4h-4',
 download:'M12 4v11M7.5 10.5 12 15l4.5-4.5M5 19.5h14',
 ext:'M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5',
 chev:'m9 6 6 6-6 6',chevd:'m6 9 6 6 6-6',
 info:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 11v5.5M12 7.8v.4',
 okc:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM8 12.2l2.8 2.8 5.2-6',
 warn:'M12 3.5 2.5 20h19zM12 10v4.5M12 17.2v.3',
 xc:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM9 9l6 6M15 9l-6 6',
 clock:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7.5V12l3 2',
 search:'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4',
 collapse:'m11 6-6 6 6 6M19 6l-6 6 6 6',
 doc:'M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6',
 filter:'M4 5h16l-6 7.5V19l-4 1.5v-8z',
 more:'M12 5.5v.5M12 12v.5M12 18v.5',
 check:'m5 12.5 4.5 4.5L19 7.5',
 arrow:'M5 12h14M13 6l6 6-6 6',
 down:'M12 5v14M6 13l6 6 6-6'};
// Logomarca oficial: arquivos em docs/assets/brand (extraídos do arquivo fornecido pela IntelSecOps).
const LOGO_H='assets/brand/intelsecops-logo-horizontal@2x.png';
const ic=(k,sz=20,cls='')=>`<svg class="ico ${cls}" viewBox="0 0 24 24" width="${sz}" height="${sz}" aria-hidden="true" focusable="false"><path d="${ICON[k]}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/></svg>`;
document.querySelectorAll('[data-ic]').forEach(e=>{e.outerHTML=ic(e.dataset.ic,e.dataset.ic==='chevd'?18:20)});

// ---------------- navegação ----------------
let L6=/[?&]layout=6\b/.test(location.search);   // ou data.json → presentation.layout='6' (prévia publicada)
const NAV0=[['Panorama',[['overview','Visão geral'],['brief','Briefing diário']]],['Inteligência',[['vulns','Vulnerabilidades'],['ransom','Ransomware'],['actors','Atores de ameaça'],['iocs','IOCs'],['brasil','Brasil']]],['Operação',[['watch','Watchlist'],['hunt','Threat Hunting']]]];
// E3 — prévia da reorganização em 6 áreas (mesmos 10 módulos; decisão visual interna)
const NAV6=[['Visão geral',[['overview','Painel'],['brief','Briefing diário']]],['Vulnerabilidades',[['vulns','CVEs e produtos']]],['Inteligência',[['ransom','Ransomware'],['actors','Atores (ATT&CK)'],['iocs','IOCs']]],['Brasil e Telecom',[['brasil','Lente Brasil & Telecom']]],['Operações',[['watch','Watchlist'],['hunt','Threat Hunting']]],['Fontes',[['sources','Saúde, método e créditos']]]];

const TITLES={overview:'Visão geral',brief:'Briefing diário',vulns:'Vulnerabilidades',ransom:'Ransomware',actors:'Atores de ameaça',iocs:'Indicadores (IOCs)',brasil:'Brasil',watch:'Watchlist',hunt:'Threat Hunting',sources:'Status das fontes'};
const VIEWS=Object.keys(TITLES);
const nlink=([k,n],extra='')=>`<a class="nlink ${k==='sources'?'status-link':''}" href="#${k}" data-v="${k}" title="${esc(n)}">${ic(k,22)}<span>${esc(n)}</span>${extra}</a>`;
const renderNav=()=>{TITLES.brasil=L6?'Brasil e Telecom':'Brasil';$('nav').innerHTML=(L6?NAV6:NAV0).map(([g,items])=>`<div class="ngroup" id="ng-${esc(g)}">${esc(g)}</div><div role="group" aria-labelledby="ng-${esc(g)}">${items.map(x=>nlink(x)).join('')}</div>`).join('')};renderNav();
$('navFoot').innerHTML=`<a class="side-status" href="#sources" data-v="sources" title="Status das fontes">${ic('sources',22,'ss-ico')}<span class="ss-body"><span class="ss-h">Status das fontes</span><span class="ss-list" id="sideStatus"></span></span><i class="sdot" id="sdot" aria-hidden="true"></i></a>`+`<button class="collapse-btn" id="collapse" type="button" aria-label="Recolher menu" aria-expanded="true" aria-controls="side">${ic('collapse',18)}<span>Recolher menu</span></button>`;

const shell=$('shell');
let mini=false;try{mini=localStorage.getItem('iso_side_mini')==='1'}catch(e){}
const setMini=m=>{mini=m;shell.classList.toggle('mini',m);$('collapse').setAttribute('aria-expanded',String(!m));$('collapse').setAttribute('aria-label',m?'Expandir menu':'Recolher menu');try{localStorage.setItem('iso_side_mini',m?'1':'0')}catch(e){}};
setMini(mini);
$('collapse').onclick=()=>setMini(!mini);
const setDrawer=o=>{shell.classList.toggle('drawer',o);$('scrim').hidden=!o;$('menuBtn').setAttribute('aria-expanded',String(o));if(o){const a=document.querySelector('#side .nlink.on')||document.querySelector('#side .nlink');a&&a.focus()}};
$('menuBtn').onclick=()=>setDrawer(true);
$('scrim').onclick=()=>{setDrawer(false);$('menuBtn').focus()};
document.querySelectorAll('#side .nlink,#side .side-status').forEach(a=>a.addEventListener('click',()=>{if(shell.classList.contains('drawer'))setDrawer(false)}));

const scrollMem={};
const show=()=>{
 const k=(location.hash||'#overview').slice(1);const v=VIEWS.includes(k)?k:'overview';
 if(cur&&cur!==v)scrollMem[cur]={y:window.scrollY,t:$('vWrap').scrollTop};
 const changed=cur!==v;cur=v;
 document.querySelectorAll('.view').forEach(s=>s.classList.toggle('on',s.id===v));
 document.querySelectorAll('#side .nlink,#side .side-status').forEach(a=>{const on=a.dataset.v===v;a.classList.toggle('on',on);on?a.setAttribute('aria-current','page'):a.removeAttribute('aria-current')});
 $('vt').textContent=TITLES[v];document.title=TITLES[v]+' | IntelSecOps Global Threat Monitor';
 renderFilters();if(D){render()}
 if(changed){const m=scrollMem[v];requestAnimationFrame(()=>{window.scrollTo(0,m?m.y:0);if(m)$('vWrap').scrollTop=m.t})}
};
addEventListener('hashchange',show);

// ---------------- valores de CVSS/EPSS ----------------
const withheld=f=>Object.values((D.public_policy&&D.public_policy.withheld_fields)||{}).some(a=>a.includes(f));
const epssPt=o=>withheld('epss')?'suspenso':(o.epss!=null?(o.epss*100).toLocaleString('pt-BR',{minimumFractionDigits:2,maximumFractionDigits:2})+'%':'N/D');
const epssTxt=o=>withheld('epss')?'suspenso':(o.epss!=null?(o.epss*100).toFixed(2)+'%':'N/D');
const cvssTxt=o=>withheld('cvss')?'suspenso':(o.cvss!=null?String(o.cvss):'N/D');   // CSV: mesmo texto da RC2.1
const NO_CVSS_TITLE='Sem pontuação CVSS nos dados coletados: avaliação ainda não publicada ou fora da janela de enriquecimento. Não equivale a zero.';
const sevBadge=o=>{if(withheld('cvss'))return '<span class="sev wh">suspenso</span>';const s=sevOf(o);return s==='none'?`<span class="sev none" title="${esc(NO_CVSS_TITLE)}">Aguardando avaliação</span>`:`<span class="sev ${s}"><i aria-hidden="true"></i>${esc(SEV_PT[s])}</span>`};
const cvssMeter=o=>{if(withheld('cvss'))return '<span class="muted">suspenso</span>';if(o.cvss==null)return `<span class="sev none" title="${esc(NO_CVSS_TITLE)}">Aguardando avaliação</span>`;const s=sevOf(o);
 return `<span class="meter" aria-label="CVSS ${esc(o.cvss)}, ${esc(SEV_PT[s])}"><span class="mt" aria-hidden="true"><i class="mf ${s}" data-wp="${(o.cvss*10).toFixed(0)}"></i></span><span class="mv">${esc(o.cvss)}</span></span>`};
const epssMeter=o=>{if(withheld('epss'))return '<span class="muted">suspenso</span>';if(o.epss==null)return '<span class="muted">N/D</span>';
 return `<span class="meter" aria-label="EPSS ${esc(epssPt(o))}"><span class="mt" aria-hidden="true"><i class="mf" data-wp="${Math.max(2,o.epss*100).toFixed(1)}"></i></span><span class="mv">${esc(epssPt(o))}</span></span>`};
const MON=['jan','fev','mar','abr','mai','jun','jul','ago','set','out','nov','dez'];
const fLong=s=>{if(!s)return 'N/D';const d=parseD(s);if(isNaN(d))return esc(s);const p=Object.fromEntries(new Intl.DateTimeFormat('en-GB',{...TZ,year:'numeric',month:'numeric',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).formatToParts(d).map(x=>[x.type,x.value]));
 return `${p.day} ${MON[+p.month-1]} ${p.year}, ${p.hour}:${p.minute} BRT`};
const fShort=s=>{const m=/^(\d{4})-(\d{2})-(\d{2})$/.exec(s||'');return m?`${m[3]}/${m[2]}`:fdt(s)};
const fDate=s=>{const m=/^(\d{4})-(\d{2})-(\d{2})$/.exec(s||'');return m?`${m[3]}/${m[2]}/${m[1]}`:(s?fdt(s):'—')};
const fDay=s=>{if(!s)return '—';const m=/^(\d{4})-(\d{2})-(\d{2})$/.exec(s);return m?`${m[3]} ${MON[+m[2]-1]} ${m[1]}`:fdt(s)};

// ---------------- painel de detalhes (Escape fecha; foco volta à linha) ----------------
let panelOrigin=null;
const showPanel=(title,sub,body,origin)=>{panelOrigin=origin||null;$('pT').textContent=title;$('pT').classList.toggle('t-plain',!/^CVE-/.test(title));$('pS').innerHTML=sub;$('pB').innerHTML=body;$('panel').hidden=false;$('panelScrim').hidden=false;shell.inert=true;applyBars();$('pB').scrollTop=0;$('pX').focus()};
const dl2=o=>'<dl class="kv2">'+Object.entries(o).map(([k,v])=>`<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')+'</dl>';
const psec=(t,b)=>`<section class="psec"><h3>${esc(t)}</h3>${b}</section>`;
// CVSS por versão, produtos/versões/CPE, origem de cada campo e resumo em português
const NVD_ST={'Analyzed':'Analisada pelo NVD','Modified':'Modificada após análise','Awaiting Analysis':'Aguardando análise do NVD','Undergoing Analysis':'Em análise pelo NVD','Received':'Recebida pelo NVD','Deferred':'Análise adiada pelo NVD'};
const FP_KIND={fornecido:'fornecido',derivado:'derivado',calculado:'calculado',inferido:'inferido'};
const FP_LBL={vendor:'Fabricante',product:'Produto',versions:'Versões afetadas',cvss:'CVSS',epss:'EPSS',exploitation:'Exploração',watch:'Watchlist',prio:'Prioridade'};
const fpTxt=x=>{const i=String(x||'').indexOf(':');return i<0?esc(x):`<span class="fpk fp-${esc(x.slice(0,i))}">${esc(FP_KIND[x.slice(0,i)]||x.slice(0,i))}</span> ${esc(x.slice(i+1))}`};
const cvssVerTxt=v=>v.cvss==null?'':`CVSS v${v.cvss_ver||'?'} ${String(v.cvss).replace('.',',')}${v.cvss_by?' ('+(v.cvss_by==='NVD'?'NVD':v.cvss_by==='CNA'?'CNA':v.cvss_by)+')':''}`;
const affTxt=v=>(v.affected||[]).map(a=>`${a.vendor?a.vendor+' ':''}${a.product}${a.versions&&a.versions.length?' '+a.versions.join('; '):''}${(a.fixed||[]).length?' ['+a.fixed.join('; ')+']':''}${(a.sources||[]).length?' {'+a.sources.join(', ')+'}':''}`).join(' | ');
// E3: rótulo compacto “Fabricante Produto +N” (todos os produtos ficam no painel e no CSV)
const vpTxt=v=>v.vendor&&v.product&&v.product.toLowerCase().startsWith(v.vendor.toLowerCase())?v.product:[v.vendor,v.product].filter(Boolean).join(' ');
const prodLbl=v=>{const b=vpTxt(v);const n=(v.affected_total||(v.affected||[]).length||0)-(b?1:0);return b?(n>0?`${b} +${n}`:b):''};
const prodMore=v=>{const n=(v.affected_total||(v.affected||[]).length||0)-(v.product?1:0);return n>0?` <span class="more-prod" title="${n} produto(s) afetado(s) adicional(is) — ver detalhes">+${n}</span>`:''};
const SSVC_PT={active:'ativa',poc:'prova de conceito',none:'sem evidência',yes:'sim',no:'não',total:'total',partial:'parcial'};
const affRow=a=>`<li><b>${esc([a.vendor,a.product].filter(Boolean).join(' '))}</b>${a.package&&a.package!==a.product?` <span class="muted">(pacote ${esc(a.package)}${a.ecosystem?' · '+esc(a.ecosystem):''})</span>`:''}<br><span class="small">Afetadas: ${esc((a.versions||[]).join('; ')||'versão não especificada pela fonte')}</span>${(a.fixed||[]).length?`<br><span class="small">${REM_ON()?'Mudanças de estado e não afetadas declaradas (não confirmam correção; ver Ação recomendada)':'Correção / não afetadas'}: ${esc(a.fixed.join('; '))}</span>`:''}<br><span class="muted small">Fonte: ${esc((a.sources||[a.source||'NIST NVD (CPE)']).join(' · '))}${a.confidence?' — '+esc(a.confidence):''}</span>${a.versions_alt?`<details class="def"><summary>Versões segundo outras fontes</summary><ul>${Object.entries(a.versions_alt).map(([k,x])=>`<li>${esc(k)}: ${esc(x.join('; '))}</li>`).join('')}</ul></details>`:''}</li>`;
// ── remediação acionável (só com presentation.remediacao; dados vindos de `rem`) ──
const REM_ORD=['patch','versao','mitigacao','compensatorio','substituicao','descontinuado','sem_correcao','divergencia','nao_informado'];
const REM_ST={patch:['🟢','Patch disponível'],versao:['🔵','Atualização para versão corrigida'],mitigacao:['🟡','Mitigação disponível'],compensatorio:['🟠','Controle compensatório'],substituicao:['🔁','Substituição do produto recomendada'],descontinuado:['⛔','Produto descontinuado'],sem_correcao:['🔴','Sem correção confirmada'],divergencia:['⚠️','Divergência entre informações'],nao_informado:['⚪','Não informado']};
const REM_CAT={corrigida_confirmada:'Correção confirmada pelo fabricante',nao_afetada:'Versão declarada não afetada',limite_exclusivo:'Limite exclusivo (inferido; não confirmado)',limite_inclusivo:'Limite inclusivo (última afetada; corrigida indeterminada)',mudanca_estado:'Mudança de estado dentro do intervalo',indeterminada:'Versão corrigida indeterminada'};
const REM_ORIG={fabricante:'Fabricante',cna_terceira:'CNA terceira',adp:'ADP',governo:'Órgão governamental / coordenador',desconhecida:'Origem não identificada'};
const remChips=r=>(r.status||[]).filter(k=>REM_ST[k]).map(k=>`<span class="tagx rem-st rem-${k}">${REM_ST[k][0]} ${esc(REM_ST[k][1])}</span>`).join(' ');
const remAcao=v=>{const r=v.rem,a=r.acao||{},o=[];
 if((a.divergencias||[]).length)o.push(`<p class="rem-alerta">⚠ Informações contraditórias na fonte — nada foi tratado como confirmado.</p>`);
 if((a.versoes||[]).length){const g={};a.versoes.forEach(x=>{const k=x.produto+' '+x.familia;(g[k]=g[k]||[]).push(x)});
  o.push(`<p class="rem-lbl">Atualizar para versão corrigida confirmada pelo fabricante</p><ul class="rem-ul">${Object.entries(g).map(([k,xs])=>`<li><b>${esc(k)}:</b> ${xs.map(x=>{const m=/aplica-se a ([^)]+)\)/.exec(x.detalhe||'');return esc('≥ '+x.versao+(m?' (para '+m[1]+')':''))}).join(' · ')}</li>`).join('')}</ul>`)}
 if((a.patch||[]).length)o.push(`<p class="rem-lbl">Patch publicado pelo fabricante</p><div class="refs">${a.patch.map(u=>aExt(u,'Patch oficial')).join('')}</div>`);
 if((a.mitigacoes||[]).length)o.push(`<p class="rem-lbl">Mitigação temporária</p>${a.mitigacoes.map(m=>`<p class="muted small">${m.oficial?'Recomendação oficial do fabricante':'Publicado por terceiro — não é recomendação oficial'} · texto original em inglês</p>${remTxt(m.texto)}`).join('')}`);
 const neg=(r.status||[]).filter(k=>['descontinuado','substituicao','sem_correcao'].includes(k));if(neg.length)o.push(`<p>${neg.map(k=>`<span class="tagx rem-st rem-${k}">${REM_ST[k][0]} ${esc(REM_ST[k][1])}</span>`).join(' ')}</p>`);
 if(a.nao_classificada)o.push(`<p class="rem-alerta">A fonte publicou orientação em texto livre que não pôde ser confirmada automaticamente (ou não é do fabricante); leia o texto da fonte abaixo e confira a origem.</p>`);
 if(!o.length)o.push(`<p class="rem-alerta">Nenhuma correção, patch ou mitigação estruturada nas fontes autorizadas. Isso não significa que não exista correção: consulte o boletim do fabricante.</p>`);
 o.push(`<p class="rem-lbl">Controle compensatório</p><p class="muted">não informado pelas fontes autorizadas</p>`);
 if((a.boletim||[]).length)o.push(`<p class="rem-lbl">Boletim no domínio oficial do fabricante</p><div class="refs">${a.boletim.map(u=>aExt(u,'Boletim do fabricante')).join('')}</div>`);
 o.push(`<p class="rem-lbl">Origem e verificação</p><p class="muted small">CNA ${esc((r.origem||{}).cna||'?')} — ${esc(REM_ORIG[(r.origem||{}).classe]||'?')} · registro CVE atualizado em ${esc(fDay((r.registro_atualizado||'').slice(0,10))||'?')} · coleta IntelSecOps ${esc(fBRT(D.generated_at))}</p>`);
 return `<div class="rem-acao"><p>${remChips(r)}</p>${o.join('')}</div>`};
const remProdutos=v=>{const r=v.rem;let h='';
 (r.conflitos||[]).forEach(c=>{h+=`<p class="rem-alerta">⚠ Divergência entre fontes — nenhum lado foi escolhido: ${esc(c.produto)} — CNA: ${esc((c.cna||[]).join('; '))} · ADP ${esc(c.adp_nome||'')}: ${esc((c.adp||[]).join('; '))}</p>`});
 h+=(r.produtos||[]).map(p=>`<div class="rem-prod"><p><b>${esc([p.fabricante,p.produto].filter(Boolean).join(' — '))}</b> <span class="muted small">Origem: ${esc(REM_ORIG[p.origem]||p.origem)} (${esc(p.origem_nome||'')}) · status padrão: ${esc(p.default||'não informado')}</span></p>${(p.obs||[]).map(x=>`<p class="rem-alerta small">Família ${esc(x.familia)}: ${x.n} limites declarados a partir da versão 0 (sobrepostos). A interpretação depende do boletim do fabricante.</p>`).join('')}${(p.familias||[]).map(f=>`<div class="tw"><table class="rem-tab"><caption>Família ${esc(f.f)} (${f.itens.length})</caption><thead><tr><th scope="col">Versão / limite</th><th scope="col">A partir de</th><th scope="col">Classificação</th></tr></thead><tbody>${f.itens.map(i=>`<tr><td>${esc((i.v||'—')+(i.d?' '+i.d:''))}</td><td>${esc(i.i||'—')}</td><td><span class="rem-cat rc-${esc(i.c)}">${esc(REM_CAT[i.c]||i.c)}</span></td></tr>`).join('')}</tbody></table></div>`).join('')}</div>`).join('');
 if((r.produtos_total||0)>(r.produtos||[]).length)h+=`<p class="muted small">Exibindo ${(r.produtos||[]).length} de ${r.produtos_total} ${r.produtos_total===1?'produto':'produtos'}.</p>`;
 return h||'<p class="muted">Sem produtos estruturados no registro.</p>'};
// política pública: texto suprimido pela política pública (possível endereço IPv4) — avisado, nunca omitido em silêncio
const remTxt=t=>t==null?'<p class="rem-sup">Texto suprimido pela política pública de publicação (possível endereço IPv4 fora de número de versão). Consulte o registro original na fonte.</p>':`<blockquote class="rem-txt" lang="en">${esc(t)}</blockquote>`;
const remTextos=v=>(v.rem.textos||[]).map(t=>`<p class="muted small">${t.classe!=='util'?'Declaração de ausência ou texto genérico (não conta como correção ou mitigação)':t.oficial?'Publicado pela CNA do fabricante':'Publicado por terceiro — não é recomendação oficial do fabricante'} · campo ${esc(t.campo)} · original em inglês</p>${remTxt(t.texto)}`).join('')+((v.rem.rejeitadas||[]).length?`<details class="rem-rej"><summary>Orientações não confirmadas automaticamente (${v.rem.rejeitadas.length})</summary><ul>${v.rem.rejeitadas.map(x=>`<li>${esc(x.versao||'?')}: ${esc(x.motivo||'')}</li>`).join('')}</ul></details>`:'');
const resumoPt=v=>{const p=[];const sev=sevOf(v);
 const alvo=prodLbl(v)||((v.affected||[])[0]?[(v.affected[0].vendor||''),v.affected[0].product].join(' ').trim():'produto não informado pela fonte');
 p.push(`${withheld('cvss')||v.cvss==null?'Vulnerabilidade sem pontuação CVSS publicada':'Vulnerabilidade de gravidade '+SEV_PT[sev].toLowerCase()+' ('+cvssVerTxt(v)+')'} em ${alvo}.`);
 const vs=(v.affected||[]).flatMap(a=>a.versions||[]).filter(x=>!/não especificada|sem versão/.test(x));
 if(vs.length)p.push(`Versões afetadas: ${vs.slice(0,3).join('; ')}${vs.length>3?' e outras':''}.`);
 if(REM_ON()&&v.rem){const st=v.rem.status||[],vs=(v.rem.acao||{}).versoes||[];
  if(st.includes('divergencia'))p.push('Há informações contraditórias sobre a correção; nenhuma foi tratada como confirmada.');
  else if(vs.length)p.push(`Correção confirmada pelo fabricante: atualizar para ${vs.slice(0,3).map(x=>'≥ '+x.versao+' ('+x.produto+' '+x.familia+')').join('; ')}${vs.length>3?' e outras':''}.`);
  else if(st.includes('patch'))p.push('Patch publicado pelo fabricante (boletim marcado como patch); versão corrigida não confirmada no registro.');
  if(st.includes('mitigacao'))p.push('Há mitigação temporária publicada.');
  if(st.includes('descontinuado'))p.push('A fonte informa que o produto foi descontinuado.');
  if(st.includes('sem_correcao'))p.push('A fonte declara que não há correção disponível.');
  if(st.length===1&&st[0]==='nao_informado')p.push('As fontes autorizadas não informam correção estruturada — isso não significa ausência de correção; consulte o boletim do fabricante.');}
 else{const fx=(v.affected||[]).flatMap(a=>a.fixed||[]).filter(x=>/^corrigida/.test(x));if(fx.length)p.push(`Correção publicada: ${fx.slice(0,2).join('; ')}.`)}
 if(v.ssvc&&v.ssvc.exploitation)p.push(`Avaliação SSVC (${v.ssvc.by||'CISA'}): exploração ${SSVC_PT[v.ssvc.exploitation]||v.ssvc.exploitation}, automatizável ${SSVC_PT[v.ssvc.automatable]||v.ssvc.automatable||'N/D'}, impacto técnico ${SSVC_PT[v.ssvc.technical_impact]||v.ssvc.technical_impact||'N/D'}.`);
 p.push(v.kev?`Exploração ativa confirmada pela inclusão no CISA KEV em ${fDate(v.kev)}${rwKnown(v)?', com uso conhecido em ransomware':''}.`:'Sem confirmação de exploração no CISA KEV na última coleta.');
 if(v.epss!=null&&!withheld('epss'))p.push(`EPSS de ${epssPt(v)} (probabilidade de exploração em 30 dias).`);
 if((v.cwe||[]).length)p.push(`Classe de falha: ${v.cwe.join(', ')}.`);
 return p.join(' ')};
const openPanel=(v,origin)=>{
 panelOrigin=origin||null;
 $('pT').textContent=v.cve;
 $('pS').innerHTML=`${pb(v.prio)} ${sevBadge(v)} ${v.kev?'<span class="tagx tag-exp">Listada no CISA KEV</span>':''}`;
 const nvd=safeUrl(v.src)&&/nvd\.nist\.gov/.test(v.src)?v.src:null;
 const lim=[];
 if(v.cvss==null&&!withheld('cvss'))lim.push('CVSS ausente nos dados coletados: exibido como “Aguardando avaliação”, nunca como zero.');
 if(v.epss==null&&!withheld('epss'))lim.push('EPSS ausente para este CVE na última coleta.');
 if(!v.vendor)lim.push('Fabricante não informado pelas fontes consultadas.');
 if(v.affected_unidentified)lim.push(`${v.affected_unidentified} entrada(s) do registro oficial sem fabricante, produto ou pacote identificados (“n/a” ou vazio) — contadas, não exibidas.`);
 if((v.divergencias||[]).length)lim.push('Há divergência de fabricante/produto entre fontes; nenhuma foi descartada (ver “Divergências entre fontes”).');
 (v.prio_limited_by||[]).length&&lim.push('Prioridade calculada sem: '+v.prio_limited_by.join(', ')+'.');
 if(v.nvd_stale)lim.push('O detalhe do NVD deste CVE passou da validade (7 dias) e não pôde ser revalidado nesta coleta (cota ou indisponibilidade). Ele é exibido com a data da consulta original e pode estar desatualizado.');
 lim.push(v.mod?'Datas de publicação e de última modificação disponíveis apenas como dia (sem horário).':'Data de publicação disponível apenas como dia (sem horário); data de última modificação não disponível para este registro.');
 if(v.vendor&&(v.fprov||{}).vendor&&/^derivado:(CPE|NIST)/.test(v.fprov.vendor))lim.push('Fabricante e produto derivados do CPE publicado pelo NVD (nomes técnicos do dicionário CPE, sem ajuste).');
 lim.push('Descrição no idioma original da fonte (inglês). O resumo em português é gerado automaticamente a partir dos campos estruturados; não é tradução nem análise humana. Nenhuma informação indica que o seu ambiente esteja vulnerável.');
 $('pB').innerHTML=
  (REM_ON()&&v.rem?psec('Resumo operacional',`<p>${esc(resumoPt(v))}</p><p class="muted small">Resumo gerado automaticamente a partir dos dados estruturados das fontes. Não é uma tradução literal da descrição original.</p>`)+psec('Ação recomendada',remAcao(v)):'')+
  psec('Identificação',dl2({'CVE':`<span class="cvel">${esc(v.cve)}</span>`,'Nome':esc(v.name||'—'),'Descrição (original)':esc(v.desc||'—'),...(REM_ON()&&v.rem?{}:{'Resumo em português':`${esc(resumoPt(v))}<br><span class="muted">Resumo gerado automaticamente a partir dos dados estruturados das fontes. Não é uma tradução literal da descrição original.</span>`}),'Publicação (NVD)':fDay(v.pub),'Última modificação (NVD)':v.mod?fDay(v.mod):'não disponível','Situação no NVD':esc(NVD_ST[v.nvd_status]||v.nvd_status||'—'),'Detalhe do NVD consultado em':v.nvd_at?`${fdt(v.nvd_at)}${v.nvd_stale?' <span class="sev none">vencido: aguardando revalidação</span>':''}`:'—','Origem do dado':esc(v._src||'—')}))+
  psec('Prioridade e justificativa',`<p>${pb(v.prio)}${v.prio_desc?` <b>${esc(v.prio_desc)}</b>`:''}${v.sev?` · gravidade ${esc(v.sev.toLowerCase())}`:''} — ${esc(v.prio_reason||'—')}</p>${(v.prio_unknown||[]).length?`<p class="muted">Sinais ainda indisponíveis: ${esc(v.prio_unknown.join(', '))} (não interpretados como risco baixo).</p>`:''}<details class="def"><summary>Regra de prioridade ${PV()}</summary><p>${esc(DEF_TXT_())}</p></details>`)+
  psec('Fabricante e produto',dl2({'Fabricante':esc(v.vendor||'não informado'),'Produto':esc(v.product||'não informado'),'Produtos afetados':esc(String(v.affected_total||(v.affected||[]).length||0)),'Origem':esc(((v.fprov||{}).vendor||'—').replace(':',': ')),'Watchlist':esc((v.watch||[]).join(', ')||'—')}))+
  psec(`Produtos e versões afetadas${(v.affected||[]).some(a=>a.sources)?'':' (CPE do NVD)'}`,(v.affected||[]).length?`<ul class="aff">${v.affected.map(affRow).join('')}</ul>${(v.affected_total||0)>(v.affected||[]).length?`<p class="muted small">Exibindo ${v.affected.length} de ${v.affected_total} ${v.affected_total===1?'produto':'produtos'}; a lista completa está no registro oficial (CVE.org).</p>`:''}${(v.cpe||[]).length?`<details class="def"><summary>CPE (${v.cpe.length})</summary><ul class="cpe">${v.cpe.map(c=>`<li><code>${esc(c)}</code></li>`).join('')}</ul></details>`:''}`:'<p class="muted">Sem configuração CPE publicada pelo NVD para este CVE na coleta. Não indica ausência de produtos afetados.</p>')+
  psec('CVSS',withheld('cvss')?'<p class="muted">Valor indisponível nesta distribuição.</p>':(v.cvss!=null?dl2({'Pontuação':`${cvssMeter(v)}`,'Gravidade':sevBadge(v),'Versão':esc('v'+(v.cvss_ver||'?')),'Pontuado por':esc(v.cvss_by==='CNA'?'CNA (via NVD)':v.cvss_by==='NVD'?'NVD':v.cvss_by||'—')}):`<p>${sevBadge(v)}</p><p class="muted">${esc(NO_CVSS_TITLE)}</p>`)+((v.cvss_all||[]).length>1?`<table class="cvss-all"><caption>Todas as pontuações publicadas</caption><thead><tr><th scope="col">Versão</th><th scope="col">Pontuação</th><th scope="col">Gravidade</th><th scope="col">Por</th></tr></thead><tbody>${v.cvss_all.map(m=>`<tr${m.ver===v.cvss_ver&&m.score===v.cvss&&m.by===v.cvss_by?' class="sel"':''}><td>v${esc(m.ver)}</td><td class="num">${esc(String(m.score).replace('.',','))}</td><td>${esc(m.sev||'—')}</td><td>${esc(m.by||'—')}</td></tr>${m.vector?`<tr class="vec"><td colspan="4"><code>${esc(m.vector)}</code></td></tr>`:''}`).join('')}</tbody></table>`:'')+`<p class="muted small">${esc((D.config&&D.config.recent&&D.config.recent.cvss_rule)||'Pontuação exibida = pontuação usada na classificação.')}</p>`)+
  ((v.divergencias||[]).length?psec('Divergências entre fontes',`<ul class="aff">${v.divergencias.map(d=>`<li><b>${esc(d.fonte)}</b> informa “${esc(d.valor||'')}”${(d.oficial||[]).length?`; o registro oficial informa “${esc(d.oficial.join('”, “'))}”`:''}.</li>`).join('')}</ul><p class="muted small">Nenhum valor foi descartado; o registro oficial (CNA) tem precedência na exibição.</p>`):'')+
  (v.ssvc?psec('SSVC (CISA)',dl2({'Exploração':esc(SSVC_PT[v.ssvc.exploitation]||v.ssvc.exploitation||'N/D'),'Automatizável':esc(SSVC_PT[v.ssvc.automatable]||v.ssvc.automatable||'N/D'),'Impacto técnico':esc(SSVC_PT[v.ssvc.technical_impact]||v.ssvc.technical_impact||'N/D'),'Avaliado por':esc(v.ssvc.by||'—')})):'')+
  psec('EPSS',withheld('epss')?'<p class="muted">Valor indisponível nesta distribuição.</p>':v.epss!=null?dl2({'Probabilidade (30 dias)':epssMeter(v),'Percentil':esc(v.pct!=null?(v.pct*100).toFixed(1):'N/D'),'Data do modelo':fDay(v.epss_date)}):'<p class="muted">N/D na última coleta.</p>')+
  psec('CISA KEV',v.kev?dl2({'Entrada no catálogo':fDay(v.kev),'Prazo federal EUA':v.due?fDay(v.due):'—','Uso em ransomware':esc(v.ransomware||'N/D')}):'<p class="muted">Não consta no catálogo KEV coletado.</p>')+
  psec('Evidências de exploração',`<p>${esc(v.exp||(v.kev?'Exploração confirmada pela inclusão no CISA KEV.':'Sem evidência de exploração nos dados coletados.'))}</p>`)+
  (REM_ON()&&v.rem?psec('Remediação: produtos, famílias e versões',remProdutos(v))+((v.rem.textos||[]).length||(v.rem.rejeitadas||[]).length?psec('Texto de correção publicado (fonte)',remTextos(v)):'')+(v.kev&&v.patch?psec('Orientação genérica da CISA (KEV)',`<p class="muted small">Instrução genérica, igual em todas as CVEs do KEV; não é mitigação específica do produto.</p><p lang="en">${esc(v.patch)}</p>`):''):psec('Recomendações de correção',`<p>${esc(v.patch||'Consultar o boletim do fabricante.')}</p>`))+
  psec('Referências oficiais',`<div class="refs">${nvd?aExt(nvd,'NVD — '+v.cve):''}${v.ref_cve?aExt(v.ref_cve,'CVE.org — '+v.cve):''}${!nvd&&!v.ref_cve?aExt(v.src):''}${(v.refs||[]).map(r=>aExt(r.url,(r.tags||[]).join(' · ')||'Referência')).join('')}</div>${(v.refs||[]).length?'<p class="muted small">Referências marcadas pelo NVD como boletim, correção ou mitigação. Links de exploit não são exibidos.</p>':''}`)+
  psec('Origem de cada campo',v.fprov&&Object.keys(v.fprov).length?dl2(Object.fromEntries(Object.entries(v.fprov).map(([k,x])=>[FP_LBL[k]||k,fpTxt(x)]))):'<p class="muted">Sem registro de proveniência nesta versão dos dados.</p>')+
  psec('Limitações dos dados',`<ul class="limits">${lim.map(x=>`<li>${esc(x)}</li>`).join('')}</ul><p class="muted">Fonte: ${srcLine(v._src||'CISA KEV')}</p>`);
 $('panel').hidden=false;$('panelScrim').hidden=false;shell.inert=true;
 applyBars();$('pB').scrollTop=0;$('pX').focus();
};
const closePanel=()=>{if($('panel').hidden)return;$('panel').hidden=true;$('panelScrim').hidden=true;shell.inert=false;
 let o=panelOrigin;if(o&&!document.contains(o)&&o.dataset&&o.dataset.cve)o=[...document.querySelectorAll(o.dataset.cve?`.row[data-cve="${CSS.escape(o.dataset.cve)}"],[data-open="${CSS.escape(o.dataset.cve)}"]`:o.dataset.k?`[data-k="${CSS.escape(o.dataset.k)}"]`:'.none')].find(x=>x.offsetParent)||null;
 if(o)o.focus();panelOrigin=null};
$('pX').onclick=closePanel;$('panelScrim').onclick=closePanel;
$('panel').addEventListener('keydown',e=>{if(e.key!=='Tab')return;const f=[...$('panel').querySelectorAll('a[href],button,summary,[tabindex]:not([tabindex="-1"])')].filter(x=>x.offsetParent!==null);if(!f.length)return;
 if(e.shiftKey&&document.activeElement===f[0]){e.preventDefault();f[f.length-1].focus()}else if(!e.shiftKey&&document.activeElement===f[f.length-1]){e.preventDefault();f[0].focus()}});
document.addEventListener('keydown',e=>{if(e.key!=='Escape')return;if(!$('panel').hidden){e.preventDefault();closePanel();return}
 const op=document.querySelector('.kinfo[open]');if(op){op.open=false;op.querySelector('summary').focus();return}
 if(shell.classList.contains('drawer')){setDrawer(false);$('menuBtn').focus()}});
document.addEventListener('click',e=>{document.querySelectorAll('.kinfo[open]').forEach(d=>{if(!d.contains(e.target))d.open=false})});

const openD=(t,s,b)=>{$('dT').textContent=t;$('dS').textContent=s;$('dB').innerHTML=b;$('dlg').showModal()};
$('dX').onclick=()=>$('dlg').close();
const dl=o=>'<dl class="kv">'+Object.entries(o).map(([k,v])=>`<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')+'</dl>';

// tabela genérica (módulos legados)
const tables={};
function table(id,cols,rows,onRow){const st=tables[id]||(tables[id]={k:null,d:1});let r=[...rows];if(st.k!=null){const c=cols[st.k];r.sort((a,b)=>{const x=c.s?c.s(a):c.v(a),y=c.s?c.s(b):c.v(b);return (x>y?1:x<y?-1:0)*st.d})}
 const max=600,more=r.length>max;
 $(id).innerHTML=`<thead><tr>${cols.map((c,i)=>`<th data-i="${i}" scope="col">${esc(c.h)}${st.k===i?(st.d>0?' ▲':' ▼'):''}</th>`).join('')}</tr></thead><tbody>${r.length?r.slice(0,max).map((o,i)=>`<tr data-i="${i}">${cols.map(c=>`<td data-l="${esc(c.h)}">${c.f?c.f(o):esc(c.v(o))}</td>`).join('')}</tr>`).join(''):`<tr><td colspan="${cols.length}" class="note">Nenhum item para os filtros atuais (ou fonte indisponível/suspensa).</td></tr>`}${more?`<tr><td colspan="${cols.length}" class="note">Mostrando ${max} de ${r.length}. Use filtros ou o CSV.</td></tr>`:''}</tbody>`;
 $(id).querySelectorAll('th').forEach(th=>th.onclick=()=>{const i=+th.dataset.i;st.d=st.k===i?-st.d:1;st.k=i;table(id,cols,rows,onRow)});
 if(onRow)$(id).querySelectorAll('tbody tr[data-i]').forEach(tr=>tr.onclick=e=>{if(e.target.closest('a,button'))return;onRow(r[+tr.dataset.i])});
 st.rows=r;st.cols=cols;}

const fN=()=>D.news.filter(n=>inP(n.date)&&(!F.t||nHit(n,F.t)));
const weekStart=w=>{const m=/^(\d{4})-W(\d{2})$/.exec(w||'');if(!m)return null;const y=+m[1],n=+m[2];const j4=new Date(Date.UTC(y,0,4));const mon=new Date(j4-((j4.getUTCDay()+6)%7)*864e5+(n-1)*7*864e5);return mon.toISOString().slice(0,10)};
const RA=()=>D.ransomware_agg||null;
const aggRows=dim=>{const a=RA();if(!a)return [];return (a.views[dim]||[]).filter(b=>inP(weekStart(b.week))||ageDays(weekStart(b.week))<=F.p+7).flatMap(b=>b.rows.map(r=>({week:b.week,dim,key:r.key,n:r.n,pooled:!!r.pooled})))};
const sumBy=rows=>{const c={};rows.forEach(r=>{c[r.key]=(c[r.key]||0)+r.n});return Object.entries(c).sort((a,b)=>b[1]-a[1])};
const DIM={group:'Grupo',country:'País',sector:'Setor'};
const DEF_V0='P1: adicionada ao CISA KEV nos últimos 14 dias e, além disso, na watchlist, com uso conhecido em ransomware, EPSS ≥ 50% ou CVSS ≥ 9. P2: demais vulnerabilidades do KEV. P3: CVSS ≥ 9 sem exploração confirmada, com EPSS ≥ 10% ou na watchlist. P4: informativo. Regra v0 calculada só com dados publicáveis; não indica que o seu ambiente esteja vulnerável.';
const DEF_V1='Prioridade operacional v1, separada da gravidade técnica (CVSS). P1 Ação imediata: exploração confirmada (CISA KEV ou SSVC) com uso em ransomware ou exploração automatizável de impacto total. P2 Alta: exploração confirmada, ou EPSS no percentil 95 ou acima. P3 Avaliar: CVSS ≥ 9 com EPSS ou exploração desconhecidos; CVSS ≥ 7 com exploração desconhecida e exploração automatizável ou impacto total; CVSS ≥ 7 sem EPSS e com exploração desconhecida; prova de conceito com CVSS ≥ 7; EPSS no percentil 80 ou acima; telecom/borda com CVSS ≥ 7. P4 Monitorar: sinais conhecidos e baixos ou gravidade abaixo de 7. Sinal ausente nunca é lido como risco baixo e aparece como indisponível. Dentro de cada faixa: gravidade e depois EPSS. Não indica que o seu ambiente esteja vulnerável.';
const PV=()=>D&&D.presentation&&D.presentation.prioritization==='v1'?'v1':'v0';
const PDESC={P1:'Ação imediata',P2:'Alta',P3:'Avaliar',P4:'Monitorar'};
const DEF_TXT_=()=>PV()==='v1'?DEF_V1:DEF_V0;


// ---------------- filtros por módulo ----------------
const FILTERS={overview:['period','tech','vendor'],vulns:['period','base','tech','vendor','prio','sev','rem'],ransom:['period'],actors:[],iocs:['period'],brasil:['period'],watch:['period'],hunt:['prio'],brief:['period'],sources:[]};
const has=k=>(FILTERS[cur]||[]).includes(k)&&(k!=='rem'||REM_ON());
let fOpen=false;
const vendorList=()=>D?[...new Set(D.vulns.map(venKey))].sort((a,b)=>a===NOVENDOR?1:b===NOVENDOR?-1:a.localeCompare(b,'pt-BR')):[];
function renderFilters(){
 const fb=$('filterbar');const set=FILTERS[cur]||[];
 if(!set.length){fb.innerHTML='';return}
 const nAct=(has('period')&&F.p!==DEF.p?1:0)+(has('base')&&VF.base!=='any'?1:0)+(has('tech')&&F.t?1:0)+(has('vendor')&&F.v?1:0)+(has('prio')?F.prios.size:0)+(has('sev')&&VF.sev!=='all'?1:0)+(has('rem')&&VF.rem?1:0);
 fb.classList.toggle('open',fOpen);
 let h='';
 const tgl=`<button type="button" class="icon-btn ftoggle" id="fToggle" aria-expanded="${fOpen}" aria-controls="filterbar" aria-label="Mais filtros${nAct?` (${nAct} ativo${nAct>1?'s':''})`:''}">${ic('filter',20)}${nAct?`<b class="fbadge">${nAct}</b>`:''}<span class="twarn" id="twarn" hidden>${ic('warn',12)}</span></button>`;
 if(has('period'))h+=`<div class="fgrp fg-period"><span class="flabel sr" id="fl-p">Período</span><div class="seg" role="group" aria-labelledby="fl-p">${PERIODS.map(([d,l])=>`<button type="button" data-p="${d}" aria-pressed="${F.p===d}">${l}</button>`).join('')}</div></div>`;
 h+=tgl;
 if(has('base'))h+=`<div class="fgrp"><span class="flabel" id="fl-b">Base temporal</span><div class="seg" role="group" aria-labelledby="fl-b">${Object.entries(BASES).map(([k,l])=>`<button type="button" data-b="${k}" aria-pressed="${VF.base===k}">${l}</button>`).join('')}</div></div>`;
 if(has('tech'))h+=`<div class="fgrp"><label class="flabel sr" for="fTech">Tecnologia</label><span class="selectish"><input class="tech" id="fTech" type="search" list="techList" placeholder="Todas as tecnologias" value="${esc(F.t)}" autocomplete="off">${ic('search',18)}</span><datalist id="techList">${(Array.isArray(watch)?watch:(D?.config?.watchlist||[])).map(t=>`<option value="${esc(t)}">`).join('')}</datalist></div>`;
 if(has('vendor'))h+=`<div class="fgrp"><label class="flabel sr" for="fVen">Fabricante</label><span class="selectish"><select id="fVen"><option value="">Todos os fabricantes</option>${vendorList().map(x=>`<option value="${esc(x)}"${F.v===x?' selected':''}>${esc(x)}</option>`).join('')}</select>${ic('chevd',18)}</span></div>`;
 if(has('prio'))h+=`<div class="fgrp"><span class="flabel" id="fl-r">Prioridade</span><div class="seg prio-seg" role="group" aria-labelledby="fl-r">${['P1','P2','P3','P4'].map(p=>`<button type="button" data-p="${p}" data-prio="1" aria-pressed="${F.prios.has(p)}">${p}</button>`).join('')}</div></div>`;
 if(has('sev'))h+=`<div class="fgrp seg-wrap"><span class="flabel" id="fl-c">Gravidade</span><div class="seg" role="group" aria-labelledby="fl-c">${Object.entries(SEVS).filter(([k])=>k!=='all').map(([k,l])=>`<button type="button" data-sev="${k}"${k==='crit'?' data-c9="1"':''} aria-pressed="${VF.sev===k}">${k==='crit'?'CVSS ≥ 9':esc(l)}</button>`).join('')}</div></div>`;
 if(has('rem')){const pres=REM_ORD.filter(k=>D.vulns.some(v=>v.rem&&(v.rem.status||[]).includes(k)));h+=`<div class="fgrp"><label class="flabel" for="fRem">Remediação</label><span class="selectish"><select id="fRem"><option value="">Todas as situações</option>${pres.map(k=>`<option value="${k}"${VF.rem===k?' selected':''}>${esc(REM_ST[k][0]+' '+REM_ST[k][1])}</option>`).join('')}<option value="sem_dados"${VF.rem==='sem_dados'?' selected':''}>Sem dados de remediação</option></select>${ic('chevd',18)}</span></div>`}
 const chips=[];
 if(has('period')&&F.p!==DEF.p)chips.push(['p',`Período: ${perTxt()}`]);
 if(has('base')&&VF.base!=='any')chips.push(['b',`Base: ${BASES[VF.base]}`]);
 if(has('tech')&&F.t)chips.push(['t',`Tecnologia: ${F.t}`]);
 if(has('vendor')&&F.v)chips.push(['v',`Fabricante: ${F.v}`]);
 if(has('prio'))[...F.prios].sort().forEach(p=>chips.push(['r:'+p,`Prioridade ${p}`]));
 if(has('sev')&&VF.sev!=='all')chips.push(['c',`Gravidade: ${SEVS[VF.sev]}`]);
 if(has('rem')&&VF.rem)chips.push(['m',`Remediação: ${VF.rem==='sem_dados'?'sem dados':REM_ST[VF.rem][1]}`]);
 h+=`<div class="factive" aria-live="polite">${chips.length?'<span>Filtros ativos:</span>'+chips.map(([k,l])=>`<span class="fchip">${esc(l)}<button type="button" data-rm="${esc(k)}" aria-label="Remover filtro ${esc(l)}">✕</button></span>`).join('')+'<button type="button" class="linkish" id="fClear">Limpar</button>':''}</div>`;
 h+=`<div class="fwarn" id="fwarn" role="note"></div>`;
 fb.innerHTML=h;
 $('fToggle').onclick=()=>{fOpen=!fOpen;renderFilters();$('fToggle').focus()};
 fb.querySelectorAll('[data-p]:not([data-prio])').forEach(b=>b.onclick=()=>{F.p=+b.dataset.p;onF()});
 fb.querySelectorAll('[data-b]').forEach(b=>b.onclick=()=>{VF.base=b.dataset.b;onF()});
 fb.querySelectorAll('[data-prio]').forEach(b=>b.onclick=()=>{const p=b.dataset.p;F.prios.has(p)?F.prios.delete(p):F.prios.add(p);onF()});
 fb.querySelectorAll('[data-sev]').forEach(b=>b.onclick=()=>{VF.sev=VF.sev===b.dataset.sev?'all':b.dataset.sev;onF()});
 fb.querySelectorAll('[data-rm]').forEach(b=>b.onclick=()=>{const k=b.dataset.rm;if(k==='p')F.p=DEF.p;else if(k==='b')VF.base='any';else if(k==='t')F.t='';else if(k==='v')F.v='';else if(k==='c')VF.sev='all';else if(k==='m')VF.rem='';else if(k.startsWith('r:'))F.prios.delete(k.slice(2));onF()});
 const fc=$('fClear');if(fc)fc.onclick=()=>{clearFilters();onF()};
 const fv=$('fVen');if(fv)fv.onchange=()=>{F.v=fv.value;onF()};
 const fr=$('fRem');if(fr)fr.onchange=()=>{VF.rem=fr.value;onF();const n=$('fRem');if(n)n.focus()};
 const ti=$('fTech');if(ti){let tm;ti.addEventListener('input',()=>{clearTimeout(tm);tm=setTimeout(()=>{F.t=ti.value.trim();saveF();if(D)render();updateChipsOnly()},250)});ti.addEventListener('keydown',e=>{if(e.key==='Enter'){F.t=ti.value.trim();onF(true)}})}
 renderWarn();
}
const clearFilters=()=>{F.p=DEF.p;F.t='';F.v='';F.prios.clear();VF.base='any';VF.sev='all';VF.rem=''};
const focusKey=()=>{const a=document.activeElement;if(!a||!$('filterbar').contains(a))return null;return a.id?'#'+a.id:a.dataset.p?`[data-p="${a.dataset.p}"]${a.dataset.prio?'[data-prio]':':not([data-prio])'}`:a.dataset.b?`[data-b="${a.dataset.b}"]`:a.dataset.sev?`[data-sev="${a.dataset.sev}"]`:null};
function onF(keepTech){const fk=focusKey();saveF();renderFilters();if(D)render();if(fk){const el=$('filterbar').querySelector(fk);el&&el.focus()}else if(keepTech){const t=$('fTech');t&&t.focus()}}
function updateChipsOnly(){const fk=focusKey();const val=$('fTech')?.value;renderFilters();const t=$('fTech');if(t&&fk==='#fTech'){t.focus();t.value=val;t.setSelectionRange(val.length,val.length)}}
// E3C: uma única descrição da cobertura efetiva do NVD (vem do data.json; dado antigo cai no texto antigo)
const nvdCov=(short)=>{const r=(D.config||{}).recent;const n=v=>String(v).replace('.',',');
 if(!r||!r.pub_days)return short?`críticas dos últimos ${(D.config||{}).nvd_critical_days||3} dias`:`críticas publicadas nos últimos ${(D.config||{}).nvd_critical_days||3} dias`;
 return short?`CVSS ≥ ${n(r.min_cvss)} publicadas em ${r.pub_days} dias; CVSS ≥ ${n(r.mod_min_cvss??9)} atualizadas em ${r.mod_days} dias`
  :`altas e críticas (CVSS selecionado ≥ ${n(r.min_cvss)}) publicadas nos últimos ${r.pub_days} dias e críticas (≥ ${n(r.mod_min_cvss??9)}) atualizadas nos últimos ${r.mod_days} dias`};
const nvdDays=()=>{const r=(D.config||{}).recent;return r&&r.pub_days?r.pub_days:((D.config||{}).nvd_critical_days||3)};
function renderWarn(){const w=$('fwarn');if(!w||!D)return;const c=D.config||{};const kd=c.kev_days||30,nd=nvdDays(),ad=c.news_days||7;const msg=[];
 if(cur==='vulns'||cur==='overview'){
  if(F.p>kd&&(cur==='overview'||VF.base!=='pub'))msg.push(`O KEV é coletado para os últimos ${kd} dias; a janela de ${perTxt()} não inclui adições anteriores.`);
  if(F.p>nd&&(cur==='overview'||VF.base==='pub'||VF.sev!=='all'))msg.push(`Fora do KEV, o NVD cobre só ${nvdCov(false)}.`);
  if(cur==='overview'&&F.p>ad)msg.push(`Avisos oficiais são coletados para os últimos ${ad} dias.`);
 }
 const tw=$('twarn');if(tw)tw.hidden=!msg.length;
 w.innerHTML=msg.length?ic('warn',16)+`<span>${esc(msg.join(' '))}</span>`:''}

// ---------------- cabeçalho e cobertura ----------------
let covOpen=false,covState='none';
const plural=(n,s,p)=>`${n} ${n===1?s:p}`;
// E3: data e hora de Brasília no formato 20/12/2026 · 14h30 BRT
const fBRT=v=>{if(!v)return '—';const d=parseD(v);if(isNaN(d))return String(v);const p=Object.fromEntries(new Intl.DateTimeFormat('en-GB',{...TZ,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).formatToParts(d).map(x=>[x.type,x.value]));return `${p.day}/${p.month}/${p.year} · ${p.hour}h${p.minute} BRT`};
const cap=t=>t&&t!=='—'?t.charAt(0).toUpperCase()+t.slice(1):t;
const waitingFirst=s=>!s.error&&!s.fetched_at&&!s.last_success&&(/aguardando/i.test(s.reason||'')||s.kind==='not_run'||!s.last_attempt);
// origem do disparo: "workflow_dispatch" pode ser manual OU agendador externo; só o campo run.origin distingue
const trigTxt=r=>{const ev=r&&r.event,o=r&&r.origin;if(o==='agendador-externo')return 'agendador externo';if(ev==='schedule')return 'agendado (GitHub)';if(ev==='workflow_dispatch')return 'sob demanda (manual ou externo sem origem registrada)';return ev||null};
const covCls=s=>{const e=effSt(s);if(e==='LIVE'||e==='EMPTY')return 'LIVE';if(e==='DEGRADED')return 'DEG';if(e==='STALE')return 'STALE';return waitingFirst(s)?'WAIT':'OFF'};
function renderMeta(){if(!D)return;
 if(D.seed){$('meta').textContent='Aguardando a primeira coleta automática.';$('coverage').className='coverage';$('coverage').innerHTML='<div class="cov-row"><span class="cov-main">Sem coleta</span></div>';return}
 const evTxt=trigTxt(D.run);
 $('meta').innerHTML=`<span class="m-lab">Última coleta <span class="dot" aria-hidden="true">•</span></span><b class="num m-full">${esc(fLong(D.generated_at))}</b><span class="m-short">${esc(fLong(D.generated_at).replace(/ \d{4},/,' •'))}</span><span class="m-long"> <span class="dot" aria-hidden="true">•</span>${esc(ageTxt(D.generated_at))}${evTxt?` <span class="dot" aria-hidden="true">•</span>disparo ${esc(evTxt)}`:''}</span>`;
 if(D.generated_at&&(Date.now()-parseD(D.generated_at))/6e4>STALE_EXEC_MIN)$('meta').insertAdjacentHTML('beforeend',' <span class="m-warn"><span class="dot" aria-hidden="true">•</span>dados desatualizados</span>');
 const ents=Object.entries(D.sources);
 const act=ents.filter(([n,s])=>s.status!=='SUSPENDED'&&(modes()[n]||'full')!=='suspended');
 const susp=ents.length-act.length;
 // E3: estados do indicador — em dia (LIVE/EMPTY recentes), qualidade parcial (DEGRADED), atrasada (STALE ou
 // coleta velha), aguardando 1ª coleta, indisponível. Suspensa nunca é falha; vazio nunca é indisponível.
 const cnt={LIVE:0,STALE:0,DEG:0,WAIT:0,OFF:0};const covOf={};
 act.forEach(([nm,s])=>{const c=covCls(s);covOf[nm]=c;cnt[c]++});
 const n=act.length,k=cnt.LIVE,usable=k+cnt.DEG;
 covState=!n?'none':k===n?'full':usable===0&&cnt.STALE===0?'down':usable===0?'stale':'partial';
 // frescor: fonte ESSENCIAL (KEV/NVD) além do limite individual — degradação explícita, mesmo com outras fontes em dia
 const ess=essAtrasadas();if(ess.length&&covState==='full')covState='partial';
 // cobertura OPERACIONAL (habilitadas em dia; suspensas não contam) separada da ABRANGÊNCIA (habilitadas/cadastradas)
 const LBL={full:['Cobertura operacional atualizada','okc'],partial:['Cobertura operacional parcial','warn'],stale:['Cobertura operacional desatualizada','clock'],down:['Cobertura operacional indisponível','xc'],none:['Nenhuma fonte em operação','xc']}[covState];
 const mainTxt=covState==='down'||covState==='none'?LBL[0]:`${LBL[0]} · ${k} de ${n}`;
 const abrTxt=HIDDEN()?`Fontes ativas · ${n}`:`Abrangência · ${n} de ${ents.length} ${ents.length===1?'fonte habilitada':'fontes habilitadas'}`;
 const sd=$('sdot');if(sd){sd.className='sdot '+covState;sd.title=LBL[0]}
 const ss=$('sideStatus');if(ss)ss.innerHTML=[[k,'em dia','i-ok'],[cnt.DEG,'qualidade parcial','i-deg'],[cnt.STALE,cnt.STALE===1?'atrasada':'atrasadas','i-late'],[cnt.WAIT,'aguardando 1ª coleta','i-wait'],[cnt.OFF,cnt.OFF===1?'indisponível':'indisponíveis','i-off'],[susp,susp===1?'suspensa':'suspensas','i-susp']].filter((x,i)=>i===0||x[0]).map(([c,t,cl])=>`<span><i class="${cl}" aria-hidden="true"></i>${c} ${t}</span>`).join('');
 const COVTXT={LIVE:['Atualizada','st-ok'],DEG:['Qualidade parcial','st-deg'],STALE:['Desatualizada','st-late'],WAIT:['Aguardando 1ª coleta','st-wait'],OFF:['Indisponível','st-off']};
 const pill=(nm,s)=>{const c=covOf[nm];let [t,cl]=COVTXT[c];if(c==='LIVE'&&(effSt(s)==='EMPTY'||(s.count??0)===0))t='Atualizada · sem registros';return `<span class="st ${cl}">${esc(t)}</span>`};
 const obs=s=>redact(s.error||s.reason||'');
 const rows=act.map(([nm,s])=>`<tr><td>${esc(nm)}</td><td>${pill(nm,s)}</td><td class="num">${s.fetched_at?esc(fBRT(s.fetched_at)):'—'}</td><td>${esc(ageTxt(s.fetched_at))}</td><td class="num">${s.fetched_at?esc(s.count??0):'—'}</td><td>${esc(obs(s))}</td></tr>`).join('');
 const cards=act.map(([nm,s])=>`<li class="cov-card"><div class="cc-h"><b>${esc(nm)}</b>${pill(nm,s)}</div><dl><dt>Última coleta válida</dt><dd>${s.fetched_at?`${esc(fBRT(s.fetched_at))}<span class="cc-age">${esc(cap(ageTxt(s.fetched_at)))}</span>`:'<span class="muted">nenhuma ainda</span>'}</dd>${s.last_attempt&&s.last_attempt!==s.fetched_at?`<dt>Última tentativa</dt><dd>${esc(fBRT(s.last_attempt))}</dd>`:''}${s.fetched_at?`<dt>Registros</dt><dd>${esc(s.count??0)}</dd>`:''}${obs(s)?`<dt>Observação</dt><dd>${esc(obs(s))}</dd>`:''}</dl></li>`).join('');
 const items=n?[`<span class="cov-item"><i class="i-ok" aria-hidden="true"></i>${k} de ${n} ${n===1?'fonte em dia':'fontes em dia'}</span>`]:[];
 if(cnt.DEG)items.push(`<span class="cov-item"><i class="i-deg" aria-hidden="true"></i>${cnt.DEG} com qualidade parcial</span>`);
 if(cnt.STALE)items.push(`<span class="cov-item"><i class="i-late" aria-hidden="true"></i>${plural(cnt.STALE,'atrasada','atrasadas')}</span>`);
 if(cnt.WAIT)items.push(`<span class="cov-item"><i class="i-wait" aria-hidden="true"></i>${cnt.WAIT} aguardando a 1ª coleta</span>`);
 if(cnt.OFF)items.push(`<span class="cov-item"><i class="i-off" aria-hidden="true"></i>${plural(cnt.OFF,'indisponível','indisponíveis')}</span>`);
 ess.forEach(e=>items.unshift(`<span class="cov-item ess" role="status"><i class="i-late" aria-hidden="true"></i>Fonte essencial indisponível: ${esc(e.fonte)} — ${e.ausente?'fonte ausente da estrutura de fontes':e.idade==null?'sem sucesso registrado':'último sucesso há '+esc(minTxt(e.idade))+' (limite '+esc(minTxt(e.limite))+')'}</span>`));
 items.push(`<span class="cov-item abr" title="Fontes habilitadas sobre o total cadastrado; não afeta a cobertura operacional">${esc(abrTxt)}</span>`);
 if(susp)items.push(`<span class="cov-item susp" title="Fontes fora de operação; não contam como falha"><i class="i-susp" aria-hidden="true"></i>${susp} suspensa${susp===1?'':'s'}<span class="sr-only"> (fora de operação)</span></span>`);
 $('coverage').className='coverage '+covState;
 $('coverage').innerHTML=`<div class="cov-row"><span class="cov-main">${ic(LBL[1],22)}<span>${esc(mainTxt)}</span></span>${items.join('')}
  <span class="cov-actions"><a class="linkish" href="#sources"><span class="lbl">Ver fontes</span>${ic('ext',16)}</a><button type="button" class="cov-toggle" id="covBtn" aria-expanded="${covOpen}" aria-controls="covDetail" aria-label="${covOpen?'Ocultar detalhes da cobertura':'Detalhes da cobertura'}"><span class="lbl">Detalhes</span>${ic('chevd',18)}</button></span></div>
  <div class="cov-detail" id="covDetail" ${covOpen?'':'hidden'}><div class="cov-counts-m">${items.join('')}</div><p class="meta">Idade da execução: ${esc(ageTxt(D.generated_at))} (${esc(fBRT(D.generated_at))}).${(ST&&ST.vuln_freshness&&ST.vuln_freshness.last_new_collection)?` Última coleta de vulnerabilidades (KEV/NVD): ${esc(ageTxt(ST.vuln_freshness.last_new_collection))}.`:''} Abaixo, a idade dos dados de cada fonte ativa: uma fonte pode estar atrasada mesmo com execução recente. Fontes suspensas não são consultadas e não contam como falha. Horários de Brasília.</p>
  <ul class="cov-cards">${cards}</ul>
  <table class="cov-table"><thead><tr><th scope="col">Fonte</th><th scope="col">Estado</th><th scope="col">Última coleta válida</th><th scope="col">Idade</th><th scope="col">Itens</th><th scope="col">Observação</th></tr></thead><tbody>${rows}</tbody></table></div>`;
 $('covBtn').onclick=()=>{covOpen=!covOpen;renderMeta();$('covBtn').focus()};
}

// ---------------- exportação ----------------
const VCSV=[['Prioridade',o=>o.prio],['CVE',o=>o.cve],['Fabricante',o=>o.vendor||''],['Produto',o=>o.product||''],['Publicação',o=>o.pub||''],['CVSS',cvssTxt],['EPSS',epssTxt],['CISA KEV',o=>o.kev||''],['Exploração',o=>o.exp||''],['Correção',o=>o.patch||''],['Fonte',o=>safeUrl(o.src)||''],
 // E3B: colunas novas no fim, para não quebrar planilhas existentes
 ['Descrição da prioridade',o=>o.prio_desc||''],['Justificativa da prioridade',o=>o.prio_reason||''],['Gravidade técnica',o=>o.sev||''],['Sinais indisponíveis',o=>(o.prio_unknown||[]).join(' | ')],
 ['Versão CVSS',o=>withheld('cvss')||o.cvss==null?'':o.cvss_ver||''],['CVSS pontuado por',o=>withheld('cvss')?'':o.cvss_by||''],['Todas as pontuações CVSS',o=>withheld('cvss')?'':(o.cvss_all||[]).map(m=>`v${m.ver} ${m.score} ${m.by||''}`.trim()).join(' | ')],
 ['Última modificação (NVD)',o=>o.mod||''],['Versões afetadas (CPE do NVD)',affTxt],['CPE',o=>(o.cpe||[]).join(' | ')],['CWE',o=>(o.cwe||[]).join(' | ')],
 ['Detalhe NVD consultado em',o=>o.nvd_at||''],['Detalhe NVD vencido',o=>o.nvd_stale?'sim':''],['Origem fabricante/produto',o=>((o.fprov||{}).vendor||'').replace(':',': ')],['Origem CVSS',o=>((o.fprov||{}).cvss||'').replace(':',': ')],
 // E3: nenhum produto omitido em silêncio — todos, com versões, correção e fonte; total e omitidos explícitos
 ['Nº de produtos afetados',o=>String(o.affected_total||(o.affected||[]).length||0)],['Produtos afetados (todos)',affTxt],
 ['Produtos não listados (além do limite)',o=>String(Math.max(0,(o.affected_total||0)-(o.affected||[]).length))],
 ['Vetores CVSS',o=>withheld('cvss')?'':(o.cvss_all||[]).filter(m=>m.vector).map(m=>`${m.by||''}: ${m.vector}`).join(' | ')],
 ['SSVC',o=>o.ssvc?`exploração=${o.ssvc.exploitation||''}; automatizável=${o.ssvc.automatable||''}; impacto=${o.ssvc.technical_impact||''} (${o.ssvc.by||''})`:''],
 ['Divergências entre fontes',o=>(o.divergencias||[]).map(d=>`${d.fonte}: ${d.valor||''}`).join(' | ')]];
// REM-025: com a remediação ligada, o CSV usa a MESMA classificação do painel (nada confirmado fora dela)
const REM_CSV=[['Remediação (situação)',o=>o.rem?(o.rem.status||[]).map(k=>(REM_ST[k]||[,k])[1]).join(' | '):'Sem dados de remediação'],
 ['Versões corrigidas confirmadas pelo fabricante',o=>o.rem?((o.rem.acao||{}).versoes||[]).map(x=>`${x.produto||''} ${x.versao||''}${x.detalhe?' ('+x.detalhe+')':''}`.trim()).join(' | '):''],
 ['Orientações não confirmadas (motivo)',o=>o.rem?(o.rem.rejeitadas||[]).map(x=>`${x.versao||''}: ${x.motivo||''}`).join(' | '):'']];
const vCsv=rows=>{const C=REM_ON()?[...VCSV,...REM_CSV]:VCSV;return csvStr([C.map(c=>c[0]),...rows.map(o=>C.map(c=>c[1](o)))])};
const exportTable=(t,name)=>download(name,csvStr([t.cols.filter(c=>c.h).map(c=>c.h),...t.rows.map(o=>t.cols.filter(c=>c.h).map(c=>c.v(o)))]));
function exportState(){
 if(!D)return {n:0,why:'Dados ainda não carregados.'};
 if(cur==='vulns'){const n=sortedVulns().length;return {n,why:n?'':'Exportação indisponível: nenhum registro no recorte atual.',run:()=>download('vulnerabilidades.csv',vCsv(sortedVulns()))}}
 if(cur==='overview'){const r=vulnRows({base:'any',prios:new Set(),sev:'all'}).sort(prioCmp);return {n:r.length,why:r.length?'':'Exportação indisponível: nenhuma vulnerabilidade no período.',run:()=>download('visao-geral-vulnerabilidades.csv',vCsv(r))}}
 if(cur==='iocs'){const r=iocRows();return {n:r.length,why:r.length?'':groupSuspended(IOC_SRCS())?'Exportação indisponível: fontes de IOCs suspensas.':'Exportação indisponível: nenhum indicador no recorte.',run:()=>download('iocs.csv',csvStr([IOC_COLS.map(c=>c[0]),...r.map(o=>IOC_COLS.map(c=>c[1](o)))]))}}
 if(cur==='sources'){const r=srcRows();return {n:r.length,why:'',run:()=>download('status-das-fontes.csv',csvStr([['Fonte','Categoria','Integração','Estado','Situação','Registros','Última coleta válida','Cobertura temporal','Motivo'],...r.map(x=>[x.n,x.cat,x.int,x.e,x.kind,x.s.fetched_at||x.e==='EMPTY'?x.s.count??0:'',x.s.fetched_at||'',x.cov,x.why])]))}}
 if(cur==='ransom'){const a=RA(),off=RW_OFF();const r=off||!a?[]:['group','country','sector'].flatMap(aggRows);return {n:r.length,why:r.length?'':HIDDEN()?'Este módulo não tem tabela exportável.':'Exportação indisponível: dados de ransomware suspensos.',run:()=>download('ransomware-agregado.csv',csvStr([['Semana ISO','Visão','Categoria','Alegações','Observação'],...r.map(o=>[o.week,DIM[o.dim]||o.dim,o.key,o.n,o.pooled?'Agrupado (células < k)':''])]))}}
 return {n:0,why:cur==='brief'?'Use “Copiar briefing” ou “Imprimir / salvar PDF” no próprio briefing.':'Este módulo não tem tabela exportável.'};
}
function renderExport(){const s=exportState();const b=$('csvAll');b.disabled=!s.n;b.title=s.n?`Exporta ${s.n} registro(s) do recorte atual`:s.why;const m=$('csvM');if(m){m.disabled=!s.n;$('csvMWhy').textContent=s.n?`${s.n} registro(s) do recorte atual`:s.why}$('csvWhy').textContent=s.why}
$('csvAll').onclick=()=>{const s=exportState();if(s.n&&s.run)s.run()};
const setMore=o=>{$('moreMenu').hidden=!o;$('moreBtn').setAttribute('aria-expanded',String(o));if(o)$('csvM').disabled?$('srcM').focus():$('csvM').focus()};
$('moreBtn').onclick=e=>{e.stopPropagation();setMore($('moreMenu').hidden)};
$('csvM').onclick=()=>{setMore(false);const s=exportState();if(s.n&&s.run)s.run();$('moreBtn').focus()};
$('srcM').onclick=()=>setMore(false);
$('moreMenu').addEventListener('keydown',e=>{if(e.key==='Escape'){e.stopPropagation();setMore(false);$('moreBtn').focus()}});
document.addEventListener('click',e=>{if(!$('moreMenu').hidden&&!e.target.closest('.more-wrap'))setMore(false)});

// ---------------- Visão geral ----------------
const goVulns=(o)=>{VF.base=o.base??'any';VF.sev=o.sev??'all';F.prios=new Set(o.prios||[]);VF.sort=o.sort||{k:null,d:1};scrollMem.vulns={y:0,t:0};saveF();if(location.hash==='#vulns')show();else location.hash='#vulns'};
const KICO={p1:'alert',kev:'layers',crit:'bug',adv:'megaphone'};
function kpiCard(id,label,value,isTxt,meta,pop,href){
 return `<div class="kpi2 k-${id}">${ic(KICO[id],46,'kico')}<div class="kbody"><a class="kgo" href="${href}" data-kpi="${id}" aria-describedby="km-${id}"><span class="kl">${label.includes('|')?`<span class="d-only">${esc(label.split('|')[0])}</span><span class="m-only">${esc(label.split('|')[1])}</span>`:esc(label)}</span><span class="kn ${isTxt?'txt':''}">${esc(value)}</span></a>
 <p class="km" id="km-${id}">${meta}</p></div>${ic('chev',20,'kgo-arrow')}
 <details class="kinfo"><summary aria-label="Como é calculado: ${esc(label.split('|')[0])}">${ic('info',18)}</summary><div class="pop">${pop}</div></details></div>`}
function renderOverview(){
 const stShort=n=>{const s=D.sources[n];const e=effSt(s);const [t,c]=(e==='LIVE'&&s&&s.origin)?['gravada','st-late']:ST_PT[e]||[e,'st-off'];const a=srcAvail(n);const sn={'CISA KEV':'KEV','NIST NVD':'NVD','CISA Advisories':'CISA'}[n]||n;return `<span class="st ${c}"><span class="srcn"><span class="srcn-l">${esc(n)}</span><span class="srcn-s" aria-hidden="true">${esc(sn)}</span> · </span>${esc(a.ok?t:a.txt)}</span>`};
 const kevA=srcAvail('CISA KEV'),nvdA=srcAvail('NIST NVD'),advA=srcAvail(ADV);
 const p1=KPI.p1.rows().length,kev=KPI.kev.rows().length,crit=KPI.crit.rows().length,adv=advRows();
 const per=esc(perTxt());
 const popTxt=(def,base,src)=>`<p>${esc(def)}</p><p class="muted">Janela: ${per} · base: ${esc(base)} · fonte: ${esc(src)}${F.t?` · tecnologia “${esc(F.t)}”`:''}${F.v?` · fabricante “${esc(F.v)}”`:''}.</p><p class="muted">Clique no cartão para abrir a lista correspondente.</p>`;
 const cards=[
  kpiCard('p1','P1 no KEV',kevA.ok?p1:kevA.txt,!kevA.ok,`<span>${per}</span>${stShort('CISA KEV')}`,popTxt(DEF_TXT_(),KPI.p1.base,'CISA KEV'),'#vulns'),
  kpiCard('kev','Adições ao KEV',kevA.ok?kev:kevA.txt,!kevA.ok,`<span>${per}</span>${stShort('CISA KEV')}`,popTxt(`Entradas no catálogo CISA KEV dentro da janela. Catálogo completo: ${D.kev_catalog?.total??'N/D'} itens (versão ${D.kev_catalog?.version??'N/D'}).`,KPI.kev.base,'CISA KEV'),'#vulns'),
  kpiCard('crit','Críticas publicadas|Críticas',withheld('cvss')?'suspenso':(nvdA.ok||kevA.ok)?crit:nvdA.txt,withheld('cvss')||!(nvdA.ok||kevA.ok),`<span>${per} · CVSS ≥ 9</span>${stShort('NIST NVD')}`,popTxt(`CVEs com CVSS ≥ 9 publicados na janela (no KEV ou não), pela mesma pontuação exibida e usada na classificação. Fora do KEV, o NVD cobre ${nvdCov(false)}. CVSS ausente não entra na contagem e nunca é tratado como zero.`,KPI.crit.base,'NIST NVD'),'#vulns'),
  kpiCard('adv','Avisos da CISA|Avisos CISA',advA.ok?adv.length:advA.txt,!advA.ok,`<span>${per}</span>${stShort(ADV)}`,popTxt('Avisos publicados pela CISA na janela. Só título e link são exibidos (modo somente links). O filtro de fabricante não se aplica a avisos.','data do aviso',ADV),'#advPane')
 ];
 $('kpis').innerHTML=cards.join('');
 $('kpis').querySelectorAll('a[data-kpi]').forEach(a=>a.onclick=e=>{const k=a.dataset.kpi;e.preventDefault();
  if(k==='adv'){const p=$('advPane');p.scrollIntoView({block:'start'});p.focus();return}
  goVulns(KPI[k].preset)});
 // prioridades para revisão (6 linhas; lista completa em Vulnerabilidades)
 const all=vulnRows({base:'any',prios:new Set(),sev:'all'});
 const top=[...all].sort(prioCmp).slice(0,6);
 $('prioMore').innerHTML=all.length?`Ver todas (${all.length}) ${ic('chev',16)}`:'';
 $('prioMore').onclick=e=>{e.preventDefault();goVulns({base:'any'})};
 $('prioMoreM').innerHTML=all.length?`Ver todas (${all.length}) ${ic('arrow',18)}`:'';$('prioMoreM').onclick=e=>{e.preventDefault();goVulns({base:'any'})};
 if(!kevA.ok&&!nvdA.ok&&!all.length){$('prioList').innerHTML=`<p class="empty"><b>Dados de vulnerabilidade indisponíveis.</b> Nenhuma coleta válida do KEV ou do NVD.</p>`}
 else if(!top.length){$('prioList').innerHTML=`<p class="empty">Nenhuma vulnerabilidade no recorte atual (${esc(perTxt())}${F.t?', tecnologia “'+esc(F.t)+'”':''}${F.v?', fabricante “'+esc(F.v)+'”':''}).</p>`}
 else $('prioList').innerHTML=`<table class="plist"><colgroup><col class="w-cve"><col class="w-prod"><col class="w-prio"><col><col class="w-kev"><col class="w-chev"></colgroup><thead class="sr-only"><tr><th scope="col">CVE</th><th scope="col">Produto</th><th scope="col">Prioridade</th><th scope="col">Motivo</th><th scope="col">Entrada no KEV</th><th scope="col">Abrir</th></tr></thead><tbody>${top.map(v=>`<tr class="row" tabindex="0" data-cve="${esc(v.cve)}" aria-label="${esc(v.prio+' '+v.cve)}"><td class="c-cve"><span class="cvel">${esc(v.cve)}</span></td><td class="c-prod"><span class="ell" title="${esc(prodLbl(v))}">${esc(prodLbl(v)||'—')}</span></td><td class="c-prio">${pb(v.prio)}</td><td class="c-reason2 reason"><span class="ell" title="${esc(v.prio_reason||'')}">${esc(v.prio_reason||'')}</span></td><td class="c-kev num" title="Entrada no KEV">${v.kev?fShort(v.kev):'<span class="muted">fora do KEV</span>'}</td><td class="chev">${ic('chev',18)}</td></tr>`).join('')}</tbody></table>`;
 bindRows($('prioList'),top);
 // fabricantes: top 5 + Outros (+ não informado), soma = total de adições
 const kv=vulnRows({base:'kev',prios:new Set(),sev:'all'});
 const ven=countBy(kv,v=>v.vendor);const noV=kv.filter(v=>!v.vendor).length;
 const top5=ven.slice(0,5),rest=ven.slice(5),restN=rest.reduce((s,x)=>s+x[1],0);
 const bars=[...top5.map(([k,n])=>({k,n,click:true}))];
 if(restN)bars.push({k:`Outros (${rest.length})`,n:restN,click:false});
 if(noV)bars.push({k:NOVENDOR,n:noV,click:true,key:NOVENDOR});
 const mx=Math.max(1,...bars.map(b=>b.n));
 $('venSub').textContent=kevA.ok?`${kv.length} adiç${kv.length===1?'ão':'ões'} · ${perTxt()}`:'';
 $('venList').innerHTML=!kevA.ok?`<p class="empty">KEV ${esc(kevA.txt)}: dados indisponíveis.</p>`:bars.length?`<div class="hbars">${bars.map(b=>b.click?`<button type="button" class="hbar" data-ven="${esc(b.key||b.k)}" aria-pressed="${F.v===(b.key||b.k)}" title="${esc(b.k)}: ${b.n} adição(ões). ${F.v===(b.key||b.k)?'Clique para remover o filtro.':'Clique para filtrar por este fabricante.'}"><span class="lab">${esc(b.k)}</span><span class="trk" aria-hidden="true"><i class="fill" data-wp="${(b.n/mx*100).toFixed(1)}"></i></span><span class="val num">${b.n}</span></button>`:`<div class="hbar static" title="${esc(rest.map(x=>x[0]+' ('+x[1]+')').join(', '))}"><span class="lab">${esc(b.k)}</span><span class="trk" aria-hidden="true"><i class="fill" data-wp="${(b.n/mx*100).toFixed(1)}"></i></span><span class="val num">${b.n}</span></div>`).join('')}</div><p class="pane-sub">Total ${bars.reduce((s,b)=>s+b.n,0)} = soma das barras · clique para filtrar</p>`:`<p class="empty">Nenhuma adição ao KEV no recorte.</p>`;
 $('venList').querySelectorAll('[data-ven]').forEach(b=>b.onclick=()=>{F.v=F.v===b.dataset.ven?'':b.dataset.ven;onF();const nb=$('venList').querySelector(`[data-ven="${CSS.escape(b.dataset.ven)}"]`);nb&&nb.focus()});
 renderSeries(kevA);
 // avisos oficiais
 $('advSub').textContent=advA.ok?`${adv.length} no período${F.v?' · sem filtro de fabricante':''}`:'';
 const show5=advOpen?adv.length:4;
 $('advList').innerHTML=!advA.ok?`<p class="empty"><b>${advA.txt==='aguardando coleta'?'Aguardando a primeira coleta.':advA.txt==='suspenso'?'Fonte fora de operação.':'Fonte indisponível.'}</b> Sem dados de avisos — isso não significa zero avisos.</p>`
  :adv.length?`<ul class="alist">${adv.slice(0,show5).map(n=>{const u=safeUrl(n.link);return `<li>${ic('doc',22,'aico')}<div>${u?`<a class="at" href="${esc(u)}" target="_blank" rel="noopener noreferrer" title="${esc(n.title)}">${esc(n.title)}</a>`:`<span class="at">${esc(n.title)}</span>`}<span class="ad">${esc(fLong(n.date))} · ${esc(n.feed||ADV)}</span></div>${u?`<a class="ext" href="${esc(u)}" target="_blank" rel="noopener noreferrer" aria-label="Abrir aviso na CISA (nova aba)" tabindex="-1">${ic('ext',16)}</a>`:'<span></span>'}</li>`}).join('')}</ul>${adv.length>4?`<button type="button" class="linkish" id="advMore">${advOpen?'Mostrar menos':`Mostrar todos (${adv.length})`}</button>`:''}`
  :`<p class="empty">Coleta válida, nenhum aviso no período.</p>`;
 const am=$('advMore');if(am)am.onclick=()=>{advOpen=!advOpen;renderOverview();applyBars();$('advMore').focus()};
 renderLatest();
}
let advOpen=false;
function renderSeries(kevA){
 const c=D.config||{};const kd=c.kev_days||30;
 const n=Math.min(F.p>=9999?kd:F.p,30);
 const s=D.sources['CISA KEV']||{};
 if(!kevA.ok){$('series').innerHTML=`<p class="empty">KEV ${esc(kevA.txt)}: série indisponível.</p>`;$('seriesSub').textContent='';return}
 const gen=dayBRT(parseD(s.fetched_at||D.generated_at));const covStart=dayBRT(new Date(parseD(s.fetched_at||D.generated_at)-kd*864e5));
 const days=[];for(let i=n-1;i>=0;i--)days.push(dayBRT(new Date(Date.now()-i*864e5)));
 const kv=D.vulns.filter(v=>v.kev&&techOk(v)&&venOk(v));
 const pts=days.map(d=>({d,gap:d>gen||d<covStart,n:kv.filter(v=>v.kev===d).length}));
 const raw=Math.max(1,...pts.map(p=>p.gap?0:p.n));const step=raw<=4?1:raw<=10?2:raw<=25?5:10;const mx=Math.ceil(raw/step)*step;
 const gaps=pts.filter(p=>p.gap).length;
 const W=Math.max(300,Math.round($('series').clientWidth||640)),H=W<480?170:W>=900?214:156,L=30,R=6,T=22,B=26,cw=(W-L-R)/n,bw=Math.min(58,cw*.7);
 const y=v=>T+(H-T-B)*(1-v/mx);
 const ev=Math.ceil(n/Math.max(2,Math.floor((W-L)/58)));
 let g='';for(let v=0;v<=mx;v+=step)g+=`<line class="gl" x1="${L}" x2="${W-R}" y1="${y(v).toFixed(1)}" y2="${y(v).toFixed(1)}"/><text class="ax" x="${L-8}" y="${(y(v)+4).toFixed(1)}" text-anchor="end">${v}</text>`;
 const bars=pts.map((p,i)=>{const cx=L+cw*i+cw/2,x=(cx-bw/2).toFixed(1);const lab=`${fDay(p.d)}: ${p.gap?'sem cobertura de coleta':p.n+' adiç'+(p.n===1?'ão':'ões')}`;
  const body=p.gap?`<rect class="gapr" x="${x}" y="${T}" width="${bw.toFixed(1)}" height="${(H-T-B).toFixed(1)}" rx="3"/><text class="vl gapv" x="${cx.toFixed(1)}" y="${T-6}" text-anchor="middle">—</text>`
   :`<rect class="bar" x="${x}" y="${y(p.n).toFixed(1)}" width="${bw.toFixed(1)}" height="${Math.max(p.n?2:0,(H-B-y(p.n))).toFixed(1)}" rx="3"/><text class="vl" x="${cx.toFixed(1)}" y="${(y(p.n)-6).toFixed(1)}" text-anchor="middle">${p.n}</text>`;
  const xl=(i===n-1||(i%ev===0&&n-1-i>=Math.ceil(ev/2)))?`<text class="ax" x="${cx.toFixed(1)}" y="${H-7}" text-anchor="middle">${W<480?(+p.d.slice(8))+' '+MON[+p.d.slice(5,7)-1]:p.d.slice(8)+'/'+p.d.slice(5,7)}</text>`:'';
  return `<g tabindex="0" role="img" aria-label="${esc(lab)}"><title>${esc(lab)}</title>${body}${xl}</g>`}).join('');
 $('seriesSub').textContent=`Base: data de entrada no KEV · ${n} dia${n===1?'':'s'}${gaps?` · ${gaps} sem cobertura`:''}`;
 $('series').innerHTML=`<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="group" aria-label="Adições ao KEV por dia. Use Tab para percorrer os dias."><defs><pattern id="hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="6" stroke="#3B5272" stroke-width="2"/></pattern></defs>${g}<line class="gl" x1="${L}" x2="${W-R}" y1="${H-B}" y2="${H-B}"/>${bars}</svg>
 ${gaps?`<div class="legend"><span><i></i>Adições no dia</span><span><i class="g"></i>Sem cobertura: fora da janela de coleta de ${kd} dias ou após a última coleta (${fDay(gen)})</span></div>`:''}
 <table class="sr-only"><caption>Adições ao KEV por dia</caption><thead><tr><th>Dia</th><th>Adições</th></tr></thead><tbody>${pts.map(p=>`<tr><td>${fDay(p.d)}</td><td>${p.gap?'sem cobertura':p.n}</td></tr>`).join('')}</tbody></table>`;
}
// ---------------- Últimas CVEs coletadas ----------------
// três recortes distintos — publicadas, atualizadas e adicionadas ao KEV (cada um pela própria data)
const REC={pub:{l:'Publicadas recentemente',col:'Publicação',ord:'data de publicação',f:'pub'},mod:{l:'Atualizadas recentemente',col:'Atualização (NVD)',ord:'data de atualização no NVD',f:'mod'},kev:{l:'Adicionadas ao KEV',col:'Entrada no KEV',ord:'data de entrada no KEV',f:'kev'}};
const recCmp=f=>(a,b)=>String(b[f]||'').localeCompare(String(a[f]||''))||b.cve.localeCompare(a.cve);
const latestRows=(rec=LF.rec)=>{const f=REC[rec].f;return D.vulns.filter(v=>!!v[f]&&inP(v[f])&&techOk(v)&&venOk(v)&&sevOk(v,LF.sev)&&(rec!=='mod'||(v.mod!==v.pub&&(!Array.isArray(v.rec_in)||v.rec_in.includes('mod'))))).sort(recCmp(f))};
function renderLatest(){
 const kevA=srcAvail('CISA KEV'),nvdA=srcAvail('NIST NVD');const c=D.config||{};
 const rows=latestRows();const top=rows.slice(0,10);const RC=REC[LF.rec];const rw=c.recent||{};
 const g=parseD(D.generated_at);const recent=(d,days)=>d&&(g-parseD(d))/864e5<=days;
 $('latestHead').innerHTML=`<span class="lt-ico">${ic('clock',30)}</span><div class="lt-tt"><div class="lt-t1"><h2 id="hLatest">Últimas CVEs coletadas</h2><span class="badge-partial" title="Não é cobertura global: recorte por gravidade e por janela no NVD${(c.recent||{}).truncated?'; limite de páginas atingido nesta coleta':''}">Cobertura parcial</span></div><p class="pane-sub">${esc(RC.l)} • ordenadas por ${esc(RC.ord)} • ${LF.rec==='mod'?`NVD: ${esc(rw.pub_days?`críticas (CVSS ≥ ${String(rw.mod_min_cvss??9).replace('.',',')}) atualizadas em ${rw.mod_days} dias`:nvdCov(true))}`:LF.rec==='kev'?`KEV: entradas dos últimos ${esc(c.kev_days||30)} dias`:`KEV (qualquer gravidade, ${esc(c.kev_days||30)} dias) e NVD (${esc(nvdCov(true).split(';')[0])})`}</p></div>
  <div class="lt-ctl"><span class="selectish sm"><label class="sr-only" for="lRec">Recorte</label><select id="lRec">${Object.entries(REC).map(([k,o])=>`<option value="${k}"${LF.rec===k?' selected':''}>${esc(o.l)}</option>`).join('')}</select>${ic('chevd',18)}</span><span class="selectish sm"><label class="sr-only" for="lSev">Severidade</label><select id="lSev">${Object.entries(SEVS).map(([k,l])=>`<option value="${k}"${LF.sev===k?' selected':''}>Severidade: ${esc(k==='crit'?'Crítica':l)}</option>`).join('')}</select>${ic('chevd',18)}</span>
  <span class="selectish sm"><label class="sr-only" for="lVen">Fabricante (filtro geral)</label><select id="lVen"><option value="">Fabricante: Todos</option>${vendorList().map(x=>`<option value="${esc(x)}"${F.v===x?' selected':''}>Fabricante: ${esc(x)}</option>`).join('')}</select>${ic('chevd',18)}</span>
  ${rows.length?`<a class="btn btn-primary btn-sm d-only2" href="#vulns" id="latestAll">Ver todas <span class="sr-only">(${rows.length})</span>${ic('arrow',18)}</a>`:''}
  <button type="button" class="icon-btn sm" id="latestToggle" aria-expanded="${LF.open}" aria-controls="latestBody" aria-label="${LF.open?'Recolher últimas CVEs':'Expandir últimas CVEs'}">${ic('chevd',18)}</button></div>`;
 const tg=$('latestToggle');tg.onclick=()=>{LF.open=!LF.open;store.set('iso_latest_open',LF.open);renderLatest();applyBars();$('latestToggle').focus()};
 $('lSev').onchange=e=>{LF.sev=e.target.value;renderLatest();applyBars();$('lSev').focus()};
 $('lRec').onchange=e=>{LF.rec=e.target.value;renderLatest();applyBars();$('lRec').focus()};
 $('lVen').onchange=e=>{F.v=e.target.value;onF();const n=$('lVen');n&&n.focus()};
 const goRec=()=>goVulns({base:LF.rec==='kev'?'kev':'pub',sev:LF.sev,sort:{k:LF.rec==='kev'?'kev':'pub',d:-1}});
 const la=$('latestAll');if(la)la.onclick=e=>{e.preventDefault();goRec()};
 const open=LF.open||matchMedia('(max-width:640px)').matches;const body=$('latestBody');body.hidden=!open;if(!open)return;
 const kevCell=v=>v.kev?`<span class="kev-yes" title="Exploração confirmada (CISA KEV) · entrada em ${fDate(v.kev)}">${ic('check',16)}Sim</span>${recent(v.kev,3)?' <span class="tagx tag-kevr" title="Entrada no KEV até 3 dias antes da última coleta">recente</span>':''}`:'<span class="muted" aria-label="Não consta no KEV">–</span>';
 const cvssB=(v,pre='')=>withheld('cvss')?'<span class="muted">suspenso</span>':v.cvss==null?`<span class="sev none" title="${esc(NO_CVSS_TITLE)}">Aguardando avaliação</span>`:`<span class="cvb ${sevOf(v)}" title="CVSS v${esc(v.cvss_ver||'?')} · ${esc(SEV_PT[sevOf(v)])}">${pre}${esc(v.cvss)}<span class="sr-only"> (${esc(SEV_PT[sevOf(v)])}, v${esc(v.cvss_ver||'?')})</span></span>`;
 const isNew=v=>recent(v.pub,1)?' <span class="tagx tag-new" title="Publicada até 24 h antes da última coleta">Nova</span>':'';
 let tbl;
 if(!kevA.ok&&!nvdA.ok&&!D.vulns.length)tbl=`<p class="empty"><b>Dados indisponíveis.</b> Nenhuma coleta válida do KEV ou do NVD — isso não significa zero CVEs.</p>`;
 else if(!top.length)tbl=`<p class="empty">Nenhuma CVE em “${esc(RC.l.toLowerCase())}” no recorte atual (${esc(perTxt())}${LF.sev!=='all'?', severidade '+esc(SEVS[LF.sev]):''}).</p>`;
 else tbl=`<div class="lt-wrap"><table class="lt"><thead><tr><th scope="col" aria-sort="descending">${esc(RC.col)} ${ic('down',14)}</th><th scope="col">CVE</th><th scope="col">Fabricante</th><th scope="col">Produto</th><th scope="col">CVSS</th><th scope="col">EPSS</th><th scope="col">KEV</th><th scope="col"><span class="sr-only">Detalhes</span></th></tr></thead><tbody>${top.map(v=>`<tr class="row" tabindex="0" data-cve="${esc(v.cve)}" aria-label="${esc(v.cve)}"><td class="c-pub num">${fDate(v[RC.f])}${LF.rec==='pub'?isNew(v):''}</td><td class="c-cve"><span class="cvel">${esc(v.cve)}</span></td><td class="c-vendor">${esc(v.vendor||'não informado')}</td><td class="c-prod">${esc(v.product||'—')}${prodMore(v)}</td><td class="c-cvss">${cvssB(v)}</td><td class="c-epss num">${esc(epssPt(v))}</td><td class="c-kev">${kevCell(v)}</td><td class="chev">${ic('chev',18)}</td></tr>`).join('')}</tbody></table></div>
  <ul class="lcards">${top.map(v=>`<li class="lcard row" tabindex="0" data-cve="${esc(v.cve)}" aria-label="${esc(v.cve)}"><div class="lc-top"><span class="cvel">${esc(v.cve)}</span>${ic('chev',20)}</div><div class="lc-prod">${esc(prodLbl(v)||'Produto não informado')}</div><div class="lc-date">${ic('clock',16)}<span class="sr-only">${esc(RC.col)}: </span>${fDate(v[RC.f])}${LF.rec==='pub'?isNew(v):''}</div><div class="lc-meta"><span>${cvssB(v,'CVSS ')}</span><span>EPSS ${esc(epssPt(v))}</span><span class="lc-kev">KEV ${v.kev?`<span class="kev-yes">${ic('check',16)}<span class="sr-only">Sim</span></span>`:'<span class="muted">—<span class="sr-only">Não</span></span>'}</span></div></li>`).join('')}</ul>`;
 const noPub=vulnRows({base:'any',prios:new Set(),sev:LF.sev}).filter(v=>!v[RC.f]).length;
 body.innerHTML=tbl+`${rows.length?`<a class="btn btn-primary btn-block m-only2" href="#vulns" id="latestAllM">Ver todas as CVEs (${rows.length}) ${ic('arrow',18)}</a>`:''}<p class="lfoot">Mostrando ${top.length} de ${rows.length} no recorte${noPub?` · ${noPub} sem ${LF.rec==='kev'?'entrada no KEV':LF.rec==='mod'?'data de atualização':'data de publicação'}`:''}. Datas só com dia (o horário não é coletado). Não é cobertura global. Descrição original e resumo em português no painel de detalhes.</p>`;
 const lm=$('latestAllM');if(lm)lm.onclick=e=>{e.preventDefault();goRec()};
 bindRows(body,top);
}
function bindRows(root,rows){const by=Object.fromEntries(rows.map(v=>[v.cve,v]));
 root.querySelectorAll('tr.row,li.row').forEach(tr=>{const go=()=>openPanel(by[tr.dataset.cve],tr);tr.onclick=e=>{if(e.target.closest('a,button'))return;go()};tr.onkeydown=e=>{if(e.target!==tr)return;if(e.key==='Enter'||e.key===' '){e.preventDefault();go()}}})}

// ---------------- Vulnerabilidades ----------------
const VCOLS=[
 {k:'prio',h:'Prioridade',cls:'c-prio',s:o=>PR[o.prio],f:o=>pb(o.prio)},
 {k:'cve',h:'CVE',cls:'c-cve',s:o=>o.cve,f:o=>`<span class="cvel">${esc(o.cve)}</span>`},
 {k:'vendor',h:'Fabricante',cls:'c-vendor',s:o=>(o.vendor||'').toLowerCase(),f:o=>`<span class="ell" title="${esc(o.vendor||'')}">${esc(o.vendor||'—')}</span>`},
 {k:'product',h:'Produto',cls:'c-product',s:o=>(o.product||'').toLowerCase(),f:o=>`<span class="ell" title="${esc(affTxt(o)||o.product||'')}">${esc(o.product||'—')}</span>${prodMore(o)}`},
 {k:'reason',h:'Motivo',cls:'c-reason',s:o=>o.prio_reason||'',f:o=>`<span class="ell" title="${esc(o.prio_reason||'')}">${esc(o.prio_reason||'')}</span>`},
 {k:'kev',h:'Entrada no KEV',cls:'c-date c-kev',s:o=>o.kev||'',f:o=>o.kev?fDay(o.kev):'<span class="muted">—</span>'},
 {k:'pub',h:'Publicação',cls:'c-date c-pub',s:o=>o.pub||'',f:o=>o.pub?fDay(o.pub):'<span class="muted">—</span>'},
 {k:'cvss',h:'CVSS',cls:'c-num c-cvss',s:o=>o.cvss??-1,f:cvssMeter},
 {k:'epss',h:'EPSS',cls:'c-num c-epss',s:o=>o.epss??-1,f:epssMeter}
];
const sortedVulns=()=>{const r=vulnRows();const st=VF.sort;if(!st.k)return r.sort(prioCmp);const c=VCOLS.find(x=>x.k===st.k);
 return [...r].sort((a,b)=>{const x=c.s(a),y=c.s(b);return ((x>y?1:x<y?-1:0)||a.cve.localeCompare(b.cve))*st.d})};
function renderVulns(){
 const rows=sortedVulns();const st=VF.sort;
 const kevA=srcAvail('CISA KEV'),nvdA=srcAvail('NIST NVD');
 $('vCount').innerHTML=`<b class="num">${rows.length}</b> vulnerabilidade${rows.length===1?'':'s'} no recorte · base: ${esc(BASES[VF.base])} · ${esc(perTxt())}${F.t?` · tecnologia “${esc(F.t)}”`:''}${F.v?` · fabricante “${esc(F.v)}”`:''}${st.k?'':' · ordem: prioridade, entrada no KEV, EPSS'}`;
 $('vDef').textContent=DEF_TXT_()+' Ordem padrão: prioridade; empates por entrada no KEV mais recente, EPSS maior e número do CVE.';
 const head=`<thead><tr>${VCOLS.map(c=>`<th scope="col" class="${c.cls}" aria-sort="${st.k===c.k?(st.d>0?'ascending':'descending'):'none'}"><button type="button" data-k="${c.k}">${esc(c.h)}<span class="sorti" aria-hidden="true">${st.k===c.k?(st.d>0?'▲':'▼'):'↕'}</span></button></th>`).join('')}<th class="c-chev" scope="col"><span class="sr-only">Abrir</span></th></tr></thead>`;
 let body;
 if(!rows.length){
  const unavailable=!kevA.ok&&!nvdA.ok&&!D.vulns.length;
  body=`<tbody><tr><td colspan="${VCOLS.length+1}" class="empty">${unavailable?'<b>Dados de vulnerabilidade indisponíveis.</b> Nenhuma coleta válida do KEV ou do NVD — isso não significa zero vulnerabilidades.':'Nenhuma vulnerabilidade no recorte atual. <button type="button" class="linkish" id="vClear">Limpar filtros</button>'}</td></tr></tbody>`;
 }else body=`<tbody>${rows.slice(0,600).map(v=>`<tr class="row" tabindex="0" data-cve="${esc(v.cve)}">${VCOLS.map(c=>`<td class="${c.cls}">${c.f(v)}</td>`).join('')}<td class="c-chev">${ic('chev',18)}</td><td class="c-meta"><span class="mm1">${esc(prodLbl(v)||'—')}</span><span class="mm2">${esc(v.prio_reason||'')}</span><span class="mm3">${v.kev?'KEV '+fDay(v.kev)+' · ':''}CVSS ${esc(v.cvss!=null&&!withheld('cvss')?v.cvss:withheld('cvss')?'suspenso':'aguardando avaliação')} · EPSS ${esc(epssPt(v))}</span></td></tr>`).join('')}</tbody>`;
 $('tV').innerHTML=head+body;
 $('tV').querySelectorAll('th button').forEach(b=>b.onclick=()=>{const k=b.dataset.k;VF.sort={k,d:VF.sort.k===k?-VF.sort.d:1};renderVulns();applyBars();renderExport();$('tV').querySelector(`th button[data-k="${k}"]`).focus()});
 const vc=$('vClear');if(vc)vc.onclick=()=>{clearFilters();onF()};
 bindRows($('tV'),rows);
}

// ---------------- render ----------------
function render(){
 if(!D)return;
 renderMeta();renderWarn();
 if(cur==='overview')renderOverview();
 if(cur==='vulns')renderVulns();
 renderModules();
 $('notices').innerHTML=((D.public_policy&&D.public_policy.notices)||[]).map(n=>esc(n)).join('<br>')+`<br>Política de publicação: ${esc(D.public_policy?.version||'N/D')} · esquema ${esc(D.schema_version??1)}`;
 applyBars();renderExport();
}
let rzT;addEventListener('resize',()=>{clearTimeout(rzT);rzT=setTimeout(()=>{if(D&&cur==='overview'){renderSeries(srcAvail('CISA KEV'))}},150)});

// módulos ainda não redesenhados: mesmo conteúdo e comportamento da RC2.1
// ======================================================================
// Sprint 02 — Entrega 4: oito módulos no padrão visual da Entrega 3
// ======================================================================
const MS=Object.assign({actQ:'',actCat:'',actMot:'',actAttr:'',actTtp:'',iocQ:'',iocT:'',iocSrc:'',iocFam:'',iocSort:{k:'last',d:-1},wQ:'',wGroup:'vendor',hPlat:'',hTtp:'',hVal:'',srcCat:''},store.get('iso_mod',{}));
const saveMS=()=>store.set('iso_mod',MS);
const RSS_SRCS=()=>NEWS_SRCS().filter(n=>n!==ADV);
const plainDate=s=>s?fdt(s).replace(/<[^>]+>/g,''):'N/D';
// cartão de indicador sem ação (mesmo desenho dos indicadores da Visão geral)
const kpiS=(cls,icon,label,val,meta,isTxt,title)=>`<div class="kpi2 ${cls}"${title?` title="${esc(title)}"`:''}>${ic(icon,46,'kico')}<div class="kbody"><div class="kgo static"><span class="kl">${esc(label)}</span><span class="kn ${isTxt?'txt':''}">${esc(val)}</span></div><p class="km">${meta}</p></div></div>`;
const hbarsS=(rows,opt={})=>{if(!rows.length)return `<p class="empty">${esc(opt.empty||'Sem dados.')}</p>`;const mx=Math.max(1,...rows.map(r=>r[1]));
 return `<div class="hbars">${rows.map(([k,n,t])=>`<div class="hbar static"${t?` title="${esc(t)}"`:''}><span class="lab">${esc(k)}</span><span class="trk" aria-hidden="true"><i class="fill" data-wp="${(n/mx*100).toFixed(1)}"></i></span><span class="val num">${esc(n)}</span></div>`).join('')}</div>`};
const stOf=name=>{const s=D.sources[name];if(!s)return ['indisponível','st-off','UNAVAILABLE'];if((modes()[name]||'')==='suspended'||s.status==='SUSPENDED')return ['suspensa','st-susp','SUSPENDED'];
 const e=effSt(s);if(e==='UNAVAILABLE'&&!s.fetched_at&&/aguardando/i.test(s.reason||''))return ['coleta ainda não ocorreu','st-off','UNAVAILABLE'];
 if((e==='LIVE'&&(s.count??0)===0)||e==='EMPTY')return ['consultada, sem registros','st-ok','EMPTY'];const [t,c]=ST_PT[e]||[e,'st-off'];return [t,c,e]};
const srcChip=name=>{const [t,c]=stOf(name);return `<span class="src-chip"><span class="st ${c}">${esc(t)}</span><span>${esc(name)}</span></span>`};
let ATK=null;   // E3: catálogo MITRE ATT&CK (attack.json); false = indisponível
const HIDDEN=()=>!!(D&&D.presentation&&D.presentation.suspended_hidden);
// E3: módulo sem fonte viável sai do menu (código preservado) — redução temporária de escopo, sem cadeado
// E4: prévia com respostas gravadas — aviso permanente; nunca apresentada como coleta ao vivo
function originBanner(){let b=$('originBanner');const o=D&&D.data_origin;if(!o){if(b)b.remove();return}
 if(!b){b=document.createElement('div');b.id='originBanner';b.className='origin-banner';b.setAttribute('role','note');$('main').prepend(b)}
 b.innerHTML=`<b>Prévia privada.</b> ${esc(o.nota||'Dados de respostas reais gravadas, não de coleta ao vivo.')} ${o.capturado_em?'Captura: '+esc(plainDate(o.capturado_em))+'.':''}`}
function navScope(){const ioc=IOC_SRCS();const off=!!D&&HIDDEN()&&(!ioc.length||groupSuspended(ioc))&&!(D.iocs||[]).length;document.querySelectorAll('[data-v="iocs"]').forEach(a=>a.hidden=off)}
const ADVS=()=>[ADV,...Object.keys((D&&D.sources)||{}).filter(n=>n!==ADV&&/aviso oficial/i.test(((D.sources[n]||{}).category||'')))].filter(n=>D&&D.sources&&D.sources[n]);
const atkLic=()=>ATK?`<p class="muted small">${esc(ATK.license.attribution)} <a href="${esc(ATK.license.url)}" target="_blank" rel="noopener noreferrer">Termos de uso</a> · ATT&CK v${esc(ATK.version||'?')} (${esc(ATK.released||'')}).</p>`:'';
const atkRow=g=>`<li><b>${aExt(g.url,g.name)}</b> <span class="muted">${esc(g.id||'')}</span>${(g.aliases||[]).length?`<br><span class="muted small">aka ${esc(g.aliases.slice(0,4).join(', '))}</span>`:''}<br><span class="small">${esc(g.resumo_attack||'')}</span><br><span class="muted small">${(g.techniques||[]).length} técnicas · ${g.software_total||0} softwares documentados${(g.platforms||[]).length?' · plataformas: '+esc(g.platforms.slice(0,5).join(', ')):''} · revisado em ${esc(g.modified||'—')}</span>${(g.refs||[]).length?`<br><span class="small">${g.refs.map(r=>aExt(r.url,r.fonte||'referência')).join(' · ')}</span>`:''}</li>`;
const suspHero=(title,text,extra='')=>`<div class="susp-hero suspended" role="note"><span class="sh-ico">${ic('xc',30)}</span><div><h3>${esc(title)}</h3><p>${esc(text)}</p>${extra}</div></div>`;
const secH=(t,sub='',right='')=>`<div class="pane-h"><div><h2>${esc(t)}</h2>${sub?`<span class="pane-sub">${sub}</span>`:''}</div>${right}</div>`;
const modHead=(kicker,lead,icon)=>`<div class="mod-head">${icon?`<span class="mh-ico">${icon}</span>`:''}<div><p class="mh-k">${esc(kicker)}</p><p class="mh-l">${esc(lead)}</p></div></div>`;
const cveBtn=v=>`<button type="button" class="cvel linkbtn" data-open="${esc(v.cve)}">${esc(v.cve)}</button>`;
const bindOpen=root=>root.querySelectorAll('[data-open]').forEach(b=>b.onclick=e=>{e.stopPropagation();const v=D.vulns.find(x=>x.cve===b.dataset.open);if(v)openPanel(v,b)});
const ssel=(id,label,opts,val)=>`<span class="selectish sm"><label class="sr-only" for="${id}">${esc(label)}</label><select id="${id}"><option value="">${esc(label)}: todos</option>${opts.map(o=>`<option value="${esc(o)}"${o===val?' selected':''}>${esc(label)}: ${esc(o)}</option>`).join('')}</select>${ic('chevd',18)}</span>`;
const nowGen=()=>parseD(D.generated_at);
const redact=s=>String(s||'').replace(/(api[_-]?key|auth[_-]?key|token|secret|password|senha)\s*[=:]\s*\S+/gi,'$1=[removido]').replace(/https?:\/\/\S+/g,'[endereço omitido]').slice(0,180);

// ---------------- Briefing diário ----------------
function briefData(){
 // E3C: o briefing usa exatamente as linhas dos indicadores (mesmos filtros de período, tecnologia e fabricante)
 const kv=KPI.kev.rows();
 const p1=KPI.p1.rows().sort(prioCmp);
 const crit=KPI.crit.rows();
 const high=vulnRows({base:'pub',prios:new Set(),sev:'high'});
 const adv=D.news.filter(n=>n._src===ADV&&inP(n.date));
 const rk=kv.filter(v=>rwKnown(v));
 const techs=countBy(p1,x=>x.watch||[]);
 const vend=countBy(kv,v=>v.vendor).filter(x=>x[1]>=3);
 // janelas recentes por DATA (as fontes só dão o dia): dia da geração e dia anterior, em UTC
 const gd=String(D.generated_at||'').slice(0,10);const d1=gd?new Date(Date.parse(gd+'T00:00:00Z')-864e5).toISOString().slice(0,10):'';
 const recentDay=x=>!!x&&!!gd&&String(x).slice(0,10)>=d1&&String(x).slice(0,10)<=gd;
 const kev2d=vulnRows({base:'any',prios:new Set(),sev:'all'}).filter(v=>recentDay(v.kev)).length;
 const crit2d=D.vulns.filter(v=>techOk(v)&&venOk(v)&&recentDay(v.pub)&&sevOf(v)==='crit').length;
 const high2d=D.vulns.filter(v=>techOk(v)&&venOk(v)&&recentDay(v.pub)&&sevOf(v)==='high').length;
 const susp=Object.entries(D.sources).filter(([n,s])=>s.status==='SUSPENDED'||(modes()[n]||'')==='suspended').map(([n])=>n);
 const unav=Object.keys(D.sources).filter(n=>!susp.includes(n)&&['UNAVAILABLE','STALE'].includes(effSt(D.sources[n])));
 const hunts=(C&&C.hunting)||[];
 const huntFor=v=>hunts.filter(h=>(h.t+' '+h.hyp).includes(v.cve.replace(/^CVE-/,'CVE-'))||(h.t+' '+h.hyp).includes(v.cve.slice(4)));
 const brCur=((C&&C.actors)||[]).filter(a=>/brasil/i.test(a.type+' '+a.conf));
 const newsOff=groupSuspended(RSS_SRCS());
 return {kv,p1,crit,high,adv,rk,techs,vend,kev2d,crit2d,high2d,gd,d1,susp,unav,hunts,huntFor,brCur,newsOff};
}
function mBrief(){
 const b=briefData(),kevA=srcAvail('CISA KEV'),advA=srcAvail(ADV);const per=perTxt();
 const covTxt={full:'Cobertura atualizada',partial:'Cobertura parcial',stale:'Cobertura desatualizada',down:'Cobertura indisponível',none:'Nenhuma fonte em operação'}[covState]||'Cobertura';
 const sum=[
  b.p1.length?`${b.p1.length} vulnerabilidade${b.p1.length===1?'':'s'} P1 no período (${per}), todas com exploração confirmada pela inclusão no CISA KEV.`:`Nenhuma vulnerabilidade P1 do CISA KEV no período (${per}).`,
  `${b.kv.length} adiç${b.kv.length===1?'ão':'ões'} ao catálogo KEV; ${b.crit.length} CVE${b.crit.length===1?'':'s'} crítica${b.crit.length===1?'':'s'} (CVSS ≥ 9) e ${b.high.length} alta${b.high.length===1?'':'s'} (CVSS 7 a 8,9) publicada${b.crit.length+b.high.length===1?'':'s'} no período${F.t||F.v?' (com os filtros de tecnologia/fabricante aplicados)':''}.`,
  `Exploração conhecida: ${b.kv.length} registro${b.kv.length===1?'':'s'} no KEV; ${b.rk.length} com uso conhecido em campanhas de ransomware segundo a CISA.`,
  HIDDEN()?null:b.techs.length?`Tecnologias da watchlist global presentes em itens P1: ${b.techs.slice(0,6).map(t=>t[0]).join(', ')}.`:'Nenhuma tecnologia da watchlist global aparece em itens P1 do período.',
  HIDDEN()?`Brasil e telecom: ${D.vulns.filter(v=>(v.lente||{}).telecom&&inP(v.kev||v.pub)).length} vulnerabilidade(s) em tecnologias de telecom e rede no período (lente IntelSecOps).`:b.newsOff?`Brasil: não há fonte nacional de avisos nem de notícias ativa nesta distribuição; há ${b.brCur.length} perfil${b.brCur.length===1?'':'s'} da curadoria manual com relação ao Brasil.`:`Brasil: ${D.news.filter(n=>n.br&&inP(n.date)).length} notícia(s) com sinal de relevância nacional no período.`,
  HIDDEN()?`Limitações: ${b.unav.length} fonte(s) indisponível(is) ou atrasada(s); a coleta de CVEs é parcial (KEV e, no NVD, ${nvdCov(false)}).`:`Limitações: ${b.susp.length} fonte${b.susp.length===1?'':'s'} suspensa${b.susp.length===1?'':'s'} e ${b.unav.length} indisponível(is) ou atrasada(s); a coleta de CVEs é parcial (KEV e, no NVD, ${nvdCov(false)}).`].filter(Boolean);
 const top=b.p1.slice(0,5);
 const facts=[`Arquivo de dados gerado em ${plainDate(D.generated_at)} (${covTxt.toLowerCase()}).`,`Catálogo KEV completo: ${D.kev_catalog?.total??'N/D'} itens (versão ${D.kev_catalog?.version??'N/D'}).`,`${b.kv.length} entradas no KEV no período; ${b.p1.length} classificadas como P1 pela regra v0.`,advA.ok?`${b.adv.length} aviso(s) oficial(is) da CISA no período (somente título e link).`:'Avisos oficiais da CISA: fonte aguardando a primeira coleta; sem dados (não significa zero avisos).'];
 const chg=[`Entradas no KEV com data de ${fDate(b.d1)} ou ${fDate(b.gd)} (dia da coleta e anterior; as datas não têm horário): ${b.kev2d}.`,`CVEs publicadas nesses dois dias: ${b.crit2d} crítica${b.crit2d===1?'':'s'} (CVSS ≥ 9) e ${b.high2d} alta${b.high2d===1?'':'s'} (CVSS 7 a 8,9).`,'Sem histórico comparável armazenado: nenhuma variação em relação a períodos anteriores é calculada.'];
 const inf=[...b.vend.map(([v,n])=>`${v} concentra ${n} adições ao KEV no período — possível foco de exploração neste fabricante.`),...(b.techs.length?[`Ambientes que usam ${b.techs.slice(0,3).map(t=>t[0]).join(', ')} tendem a exigir revisão prioritária, por coincidência com itens P1.`]:[])];
 const rec=[...top.map(v=>`${v.cve} (${prodLbl(v)}): ${v.patch&&v.patch!=='Ver fabricante'?'seguir a ação exigida pela CISA — aplicar as mitigações do fabricante'+(v.due?` (prazo federal EUA ${plainDate(v.due)})`:''):'consultar o boletim do fabricante'}.`),...top.flatMap(v=>b.huntFor(v).map(h=>`Executar o cenário de hunting “${h.t}” (${hSummary(hNorm(h,hunts.indexOf(h))).txt.toLowerCase()}; validação por consulta).`)).filter((x,i,a)=>a.indexOf(x)===i)];
 const lim=[...(HIDDEN()?[]:[`Fontes fora de operação: ${b.susp.length?b.susp.join(', '):'nenhuma'}.`]),`Fontes indisponíveis ou atrasadas: ${b.unav.length?b.unav.join(', '):'nenhuma'}.`,'Publicação de CVE disponível só como data; ausência de registro não indica ausência de ameaça.','Nenhum ambiente é considerado vulnerável ou comprometido sem evidências próprias; não há contexto organizacional, financeiro ou de ativos.'];
 const threats=top.map((v,i)=>{const refs=[safeUrl(v.src)&&/nvd/.test(v.src)?aExt(v.src,'NVD'):'',v.ref_cve?aExt(v.ref_cve,'CVE.org'):''].filter(Boolean).join(' · ');
  return `<li class="threat"><span class="th-n">${i+1}</span><div class="th-b"><div class="th-top">${cveBtn(v)} ${pb(v.prio)} <span class="th-prod">${esc(prodLbl(v)||'Produto não informado')}</span></div>
  <dl class="th-dl"><dt>Justificativa</dt><dd>${esc(v.prio_reason||'—')}</dd><dt>Exploração</dt><dd>${esc(v.exp||'—')}${v.kev?` · KEV desde ${fDate(v.kev)}`:''}${rwKnown(v)?' · uso conhecido em ransomware (CISA)':''}</dd>
  <dt>Recomendação</dt><dd>${v.patch&&v.patch!=='Ver fabricante'?'Ação exigida pela CISA: aplicar as mitigações do fabricante'+(v.due?`; prazo federal EUA ${esc(plainDate(v.due))}`:'')+'.':'Consultar o boletim do fabricante.'}</dd><dt>Referência</dt><dd>${refs||'—'}</dd></dl></div></li>`}).join('');
 const block=(cls,icon,t,items,note)=>`<section class="ab ${cls}"><h3>${ic(icon,18)}${esc(t)}</h3>${items.length?`<ul>${items.map(x=>`<li>${esc(x)}</li>`).join('')}</ul>`:`<p class="muted">${esc(note||'Nada a registrar.')}</p>`}${note&&items.length?`<p class="ab-note">${esc(note)}</p>`:''}</section>`;
 const meta=[['Gerado em',plainDate(D.generated_at)],['Período de referência',per],['Cobertura',covTxt],['Disparo',trigTxt(D.run)||'não registrado']];
 $('m-brief').innerHTML=`<article class="brief" id="briefDoc" aria-label="Briefing diário de inteligência de ameaças">
  <header class="br-head"><img class="br-logo" src="${LOGO_H}" width="666" height="235" alt="IntelSecOps"><div class="br-tt"><p class="br-kicker">Relatório diário</p><h2>Briefing diário de inteligência de ameaças</h2>
   <div class="br-meta">${meta.map(([k,v])=>`<span><small>${esc(k)}</small><b>${esc(v)}</b></span>`).join('')}</div></div></header>
  <div class="br-flags"><span class="flag f-auto">${ic('check',14)}Geração automatizada e determinística, sem IA externa</span><span class="flag f-rev">${ic('warn',14)}Revisão humana pendente antes de distribuir</span><span class="flag f-cov f-${esc(covState)}">${esc(covTxt)}</span></div>
  <div class="br-actions no-print"><button type="button" class="btn btn-primary btn-sm" id="brCopyAll">${ic('doc',18)}Copiar briefing completo</button><button type="button" class="btn btn-sm" id="brCopySum">Copiar resumo executivo</button><button type="button" class="btn btn-sm" id="brPreview" aria-pressed="${document.body.classList.contains('printview')}">Visualização para impressão</button><button type="button" class="btn btn-sm" id="brPrint">Imprimir / salvar PDF</button></div>
  <section class="br-sec br-sum"><h3>Resumo executivo</h3><ul>${sum.map(x=>`<li>${esc(x)}</li>`).join('')}</ul></section>
  <div class="kpis br-kpis">${kpiS('k-p1','alert','Vulnerabilidades P1',kevA.ok?b.p1.length:kevA.txt,`${esc(per)} · KEV`,!kevA.ok)}${kpiS('k-kev','layers','Adições ao KEV',kevA.ok?b.kv.length:kevA.txt,`${esc(per)} · CISA KEV`,!kevA.ok)}${kpiS('k-crit','bug','Críticas publicadas',b.crit.length,`${esc(per)} · CVSS ≥ 9`)}${kpiS('k-adv','megaphone','Avisos oficiais',advA.ok?b.adv.length:advA.txt,`${esc(per)} · CISA`,!advA.ok)}${kpiS('k-sub','ransom','Uso em ransomware (KEV)',kevA.ok?b.rk.length:kevA.txt,`${esc(per)} · campo da CISA`,!kevA.ok)}</div>
  <section class="br-sec"><h3>Principais ameaças</h3>${top.length?`<ol class="threats">${threats}</ol>`:'<p class="empty">Nenhuma vulnerabilidade P1 no período.</p>'}</section>
  <div class="ab-grid">${block('ab-fact','check','Fatos',facts)}${block('ab-chg','clock','Mudanças observadas',chg,'Observações dentro da janela da coleta atual; não são variações históricas.')}${block('ab-inf','info','Inferências (identificadas como tais)',inf,'Inferências automáticas baseadas em contagem; não confirmadas por analista.')}${block('ab-rec','arrow','Recomendações',rec,'Recomendações vindas do texto oficial da CISA e da curadoria de hunting.')}${block('ab-lim','warn','Limitações da análise',lim)}</div>
  <footer class="br-foot">IntelSecOps · Global Threat Monitor — briefing montado a partir de dados públicos autorizados (CISA KEV, NIST NVD, FIRST EPSS e avisos da CISA em modo somente links). This product uses the NVD API but is not endorsed or certified by the NVD.</footer></article>`;
 const txtAll=['IntelSecOps — Briefing diário de inteligência de ameaças',...meta.map(([k,v])=>`${k}: ${v}`),'Geração automatizada e determinística, sem revisão humana','','RESUMO EXECUTIVO',...sum.map(x=>'- '+x),'','PRINCIPAIS AMEAÇAS',...top.map((v,i)=>`${i+1}. ${v.cve} — ${prodLbl(v)} — ${v.prio} — ${v.prio_reason||''}${v.ref_cve?' — '+v.ref_cve:''}`),'','FATOS',...facts.map(x=>'- '+x),'','MUDANÇAS OBSERVADAS',...chg.map(x=>'- '+x),'','INFERÊNCIAS (não confirmadas)',...(inf.length?inf:['Nenhuma.']).map(x=>'- '+x),'','RECOMENDAÇÕES',...rec.map(x=>'- '+x),'','LIMITAÇÕES',...lim.map(x=>'- '+x)].join('\n');
 const txtSum=['IntelSecOps — Resumo executivo',`Gerado em ${plainDate(D.generated_at)} · período ${per} · ${covTxt}`,...sum.map(x=>'- '+x),'(Geração automatizada, sem revisão humana.)'].join('\n');
 $('brCopyAll').onclick=()=>copy(txtAll,'Briefing copiado');$('brCopySum').onclick=()=>copy(txtSum,'Resumo executivo copiado');
 $('brPreview').onclick=()=>{document.body.classList.toggle('printview');$('brPreview').setAttribute('aria-pressed',String(document.body.classList.contains('printview')))};
 $('brPrint').onclick=()=>{try{window.print()}catch(e){toast('A impressão não está disponível neste visualizador.')}};
 window.__brief={all:txtAll,sum:txtSum};
 bindOpen($('m-brief'));
}

// ---------------- Ransomware Intelligence ----------------
function mRansom(){
 const off=RW_OFF(),a=RA();
 const rk=D.vulns.filter(v=>v.kev&&rwKnown(v)&&inP(v.kev)).sort(prioCmp);
 const advR=D.news.filter(n=>ADVS().includes(n._src)&&/ransom/i.test(n.title||'')&&inP(n.date));
 const actR=((C&&C.actors)||[]).filter(x=>/ransom/i.test(x.type));
 const advA=srcAvail(ADV);
 const authorized=`<div class="work">
  <section class="pane span7">${secH('Vulnerabilidades com uso conhecido em ransomware','CISA KEV · campo “knownRansomwareCampaignUse” · '+esc(perTxt()))}${rk.length?`<ul class="rows">${rk.slice(0,8).map(v=>`<li class="r-row">${cveBtn(v)}${pb(v.prio)}<span class="ell">${esc(prodLbl(v))}</span><span class="muted num">KEV ${fShort(v.kev)}</span></li>`).join('')}</ul>`:'<p class="empty">Nenhum registro do KEV no período com uso conhecido em ransomware.</p>'}</section>
  <section class="pane span5">${secH('Avisos oficiais relacionados',srcChip(ADV))}${!advA.ok?`<p class="empty">Sem dados de avisos (${esc(advA.txt)}) — não significa ausência de avisos.</p>`:advR.length?`<ul class="alist">${advR.slice(0,5).map(n=>`<li>${ic('doc',22,'aico')}<div><span class="at">${aExt(n.link,n.title)}</span><span class="ad">${esc(plainDate(n.date))}</span></div><span></span></li>`).join('')}</ul>`:'<p class="empty">Nenhum aviso da CISA com “ransomware” no título no período.</p>'}
   ${secH('Perfis na curadoria')}${actR.length?actR.map(x=>`<button type="button" class="mini-card" data-actor="${esc(x.n)}"><b>${esc(x.n)}</b><span>${esc(x.type)} · ${esc(x.mot||'motivação não documentada')}</span></button>`).join(''):'<p class="empty">Nenhum perfil de ransomware na curadoria.</p>'}</section></div>`;
 const method=`<section class="pane method">${secH('Metodologia')}<ul class="checks"><li>Alegações publicadas por grupos criminosos não são confirmações de incidente.</li><li>Somente agregados por semana ISO, por grupo, país ou setor — sem cruzamento entre dimensões.</li><li>Células com menos de k registros entram em “Outros” ou são omitidas (supressão complementar).</li><li>Nomes de vítimas nunca são coletados para publicação nem exibidos.</li></ul></section>`;
 let body;
 if(off||!a){
  const planned=['Total de vítimas alegadas','Grupos no período','Países afetados','Setores afetados','Alegações relacionadas ao Brasil','Grupos com mais alegações','Distribuição por país','Distribuição por setor','Evolução semanal'];
  const atkR=ATK?ATK.groups.filter(g=>(g.sinais||[]).includes('ransomware')):[];
  body=`<div class="kpis">${kpiS('k-p1','vulns','CVEs com uso em ransomware',rk.length,'CISA KEV · '+esc(perTxt()))}${kpiS('k-adv','doc','Avisos oficiais',advR.length,'com “ransomware” no título')}${kpiS('k-kev','actors','Grupos documentados',atkR.length||'—',ATK?'MITRE ATT&CK · histórico':'catálogo indisponível')}</div>`+authorized+(atkR.length?`<section class="pane">${secH('Grupos e operações de ransomware documentados','MITRE ATT&CK · referência curada, não feed de incidentes')}<ul class="aff atk">${atkR.slice(0,12).map(atkRow).join('')}</ul>${atkR.length>12?`<p class="muted small">+${atkR.length-12} no catálogo (Atores).</p>`:''}${atkLic()}</section>`:'')+`<section class="pane method">${secH('Escopo e metodologia')}<ul class="checks"><li>Mostramos vulnerabilidades com uso conhecido em ransomware (CISA KEV), avisos oficiais e grupos documentados no MITRE ATT&CK.</li><li><b>Recente</b> = vulnerabilidades e avisos do período selecionado (${esc(perTxt())}). <b>Histórico</b> = grupos e operações documentados no ATT&CK, sem indicação de atividade atual.</li><li>Incidente confirmado só entra com divulgação oficial (vítima, regulador ou aviso governamental). Não publicamos contagem de vítimas alegadas: alegação de grupo criminoso não é incidente confirmado.</li><li>Ausência de itens não significa ausência de ataques.</li></ul></section>`;
  if(!HIDDEN())body=suspHero('Alegações de ransomware indisponíveis','Não há fonte de alegações ativa nesta distribuição; por isso não há indicadores nem gráficos de alegações, e nada é apresentado como zero.',`<div class="planned"><span class="pl-t">Previsto para quando houver dados autorizados:</span>${planned.map(p=>`<span class="pl">${esc(p)}</span>`).join('')}</div>`)+`<h3 class="sec-t">Conteúdo autorizado disponível</h3>`+authorized+method;
 }else{
  const wk=(a.totals||[]).filter(t=>inP(weekStart(t.week))||ageDays(weekStart(t.week))<=F.p+7);
  const tot=wk.reduce((s,t)=>s+t.n,0);const grp=sumBy(aggRows('group')),cty=sumBy(aggRows('country')),sec=sumBy(aggRows('sector'));
  const br=cty.filter(([k])=>/^(BR|Brazil|Brasil)$/i.test(k)).reduce((s,x)=>s+x[1],0);
  const realCount=l=>l.filter(([k])=>!/^Outros$/i.test(k)).length;
  body=`<div class="kpis">${kpiS('k-p1','ransom','Vítimas alegadas',tot,'soma das semanas publicadas')}${kpiS('k-kev','actors','Grupos identificados',realCount(grp),'acima do limiar k='+esc(a.k))}${kpiS('k-adv','brasil','Países',realCount(cty),'acima do limiar')}${kpiS('k-crit','grid','Setores',realCount(sec),'acima do limiar')}${kpiS('k-ok','brasil','Alegações — Brasil',br,'agregado; pode estar em “Outros”')}</div>
  <div class="work"><section class="pane span4">${secH('Grupos com mais alegações')}${hbarsS(grp.slice(0,8).map(([k,n])=>[k,n]))}</section><section class="pane span4">${secH('Por país')}${hbarsS(cty.slice(0,8))}</section><section class="pane span4">${secH('Por setor')}${hbarsS(sec.slice(0,8))}</section>
  <section class="pane span12">${secH('Evolução semanal','alegações por semana ISO')}${hbarsS(wk.map(t=>[t.week,t.n]).reverse())}<p class="pane-sub">${esc(a.note||'')}${(a.omitted||[]).length?` ${a.omitted.length} recorte(s) omitido(s) por terem menos de k registros.`:''}</p></section></div>`+`<h3 class="sec-t">Conteúdo relacionado</h3>`+authorized+method;
 }
 $('m-ransom').innerHTML=modHead('Ransomware Intelligence',HIDDEN()&&(off||!a)?'Vulnerabilidades com uso conhecido em ransomware, avisos oficiais e grupos documentados.':'Alegações de grupos de ransomware em agregados anônimos, avisos oficiais e perfis da curadoria.',ic('ransom',28))+body;
 bindOpen($('m-ransom'));
 $('m-ransom').querySelectorAll('[data-actor]').forEach(b=>b.onclick=()=>{const x=C.actors.find(y=>y.n===b.dataset.actor);if(x)openActor(x,b)});
}

// ---------------- Threat Actor Intelligence ----------------
const actName=x=>String(x.n).replace(/\s*\(.*\)\s*$/,'');
const actAliases=x=>{const m=/\(([^)]*)\)/.exec(x.n||'');return m?m[1].split(/,\s*/).map(s=>s.replace(/^ex-/i,'')).filter(Boolean):[]};
const actAttr=x=>/sem atribui/i.test(x.conf||'')?['Atribuição indisponível','a-none']:/confirmad/i.test(x.conf||'')?['Atribuição confirmada pela fonte','a-conf']:/suspeit|prováve|provavel|possível/i.test(x.conf||'')?['Atribuição reportada (hipótese da fonte)','a-hyp']:['Atribuição reportada','a-rep'];
const actMot=x=>{const m=x.mot||'';return !m?['não documentada','']:/prováve|provavel/i.test(m)?[m.replace(/\s*\(prov[aá]vel\)/i,''),'hipótese']:[m,'documentada']};
const ttpId=t=>(/^(T\d{4}(?:\.\d{3})?)/.exec(t)||[])[1]||t;
function actFiltered(){const q=MS.actQ.trim().toLowerCase();return ((C&&C.actors)||[]).filter(x=>(!q||[x.n,x.type,x.mot,x.sec,x.camp].join(' ').toLowerCase().includes(q))&&(!MS.actCat||x.type===MS.actCat)&&(!MS.actMot||actMot(x)[0]===MS.actMot)&&(!MS.actAttr||actAttr(x)[0]===MS.actAttr)&&(!MS.actTtp||(x.ttp||[]).some(t=>ttpId(t)===MS.actTtp)))}
function openActor(x,origin){
 const [at,ac]=actAttr(x),[mot,mk]=actMot(x);const host=(()=>{try{return new URL(x.src).hostname}catch(e){return null}})();
 const rel=((C&&C.hunting)||[]).filter(h=>String(h.ttp||'').split(/,\s*/).some(t=>(x.ttp||[]).map(ttpId).includes(t.trim())));
 showPanel(actName(x),`<span class="tagx ${ac}">${esc(at)}</span> <span class="tagx tag-en">${esc(x.type)}</span>`,
  psec('Identificação',dl2({'Nome principal':esc(actName(x)),'Aliases':esc(actAliases(x).join(', ')||'não registrados'),'Categoria':esc(x.type),'Motivação':`${esc(mot)} <span class="muted">(${esc(mk||'indisponível')})</span>`}))+
  psec('Atribuição',`<p>${esc(x.conf||'Informação indisponível.')}</p><p class="muted">Texto da curadoria. A plataforma não atribui nacionalidade, patrocínio estatal ou autoria por conta própria.</p>`)+
  psec('Descrição e histórico documentado',`<p>${esc(x.camp||'Informação indisponível.')}</p>`)+
  psec('Setores e regiões associados',dl2({'Setores':esc(x.sec||'informação indisponível'),'Regiões':'informação indisponível na curadoria'}))+
  psec('Técnicas MITRE ATT&CK',(x.ttp||[]).length?`<ul class="ttp-list">${x.ttp.map(t=>`<li><code>${esc(ttpId(t))}</code> ${esc(t.replace(ttpId(t),'').trim())}</li>`).join('')}</ul><p class="muted">Táticas não registradas na curadoria.</p>`:'<p class="muted">Informação indisponível.</p>')+
  psec('Famílias de malware e campanhas',`<p class="muted">Não registradas em campos próprios; ferramentas e campanhas citadas aparecem no histórico acima.</p>`)+
  psec('Indicadores',`<p>${esc(x.ioc||'Informação indisponível.')}</p>`)+
  psec('Recomendações defensivas',rel.length?`<p class="muted">Cenários de hunting com técnica ATT&CK em comum (relação por técnica, não por atribuição):</p><ul class="limits">${rel.map(h=>`<li>${esc(h.t)}</li>`).join('')}</ul>`:'<p class="muted">Nenhum cenário de hunting com técnica em comum.</p>')+
  (ATK&&ATK.vinculos_curadoria&&ATK.vinculos_curadoria[x.n]?psec('MITRE ATT&CK',`<p>${aExt(ATK.vinculos_curadoria[x.n].url,ATK.vinculos_curadoria[x.n].name+' ('+ATK.vinculos_curadoria[x.n].id+')')}</p><p class="muted small">Vínculo por nome ou alias idêntico; não é atribuição nova.</p>`):'')+
  psec('Referências e proveniência',`<div class="refs">${aExt(x.src,host?'Relatório original — '+host:'Relatório original')}</div><p class="muted">Curadoria manual (docs/curated.json), atualizada em ${fdt(C.updated)}. Revisão individual do perfil não registrada. Estar cadastrado não significa que o ator esteja ativo.</p>`),origin);
}
function mActors(){
 const all=(C&&C.actors)||[];
 if(!all.length){$('m-actors').innerHTML=modHead('Threat Actor Intelligence','Perfis de atores de ameaça mantidos por curadoria manual.',ic('actors',28))+'<p class="empty">Curadoria de atores indisponível.</p>';return}
 const list=actFiltered();const ttps=countBy(all,x=>(x.ttp||[]).map(ttpId));
 const cats=[...new Set(all.map(x=>x.type))].sort(),mots=[...new Set(all.map(x=>actMot(x)[0]))].sort(),attrs=[...new Set(all.map(x=>actAttr(x)[0]))].sort();
 const rep=all.filter(x=>actAttr(x)[1]!=='a-none').length;
 $('m-actors').innerHTML=modHead('Threat Actor Intelligence','Consulta a perfis mantidos por curadoria manual. Somente relações documentadas; nenhuma atribuição automática.',ic('actors',28))+
 `<div class="kpis">${kpiS('k-kev','actors','Atores catalogados',all.length,'curadoria manual')}${kpiS('k-adv','doc','Com atribuição reportada',rep,'por fonte citada; nenhuma confirmada pela plataforma')}${kpiS('k-sub','clock','Revisão individual','não registrada','curadoria geral em '+esc(plainDate(C.updated)),true,'O arquivo de curadoria não registra revisão por perfil.')}${kpiS('k-crit','grid','Técnicas ATT&CK',ttps.length,'técnicas distintas citadas')}</div>
 ${ftTgl()}<div class="ftools ftc${MS.ftOpen?' open':''}" id="ftc" role="search"><label class="sr-only" for="aQ">Buscar por nome ou alias</label><span class="selectish"><input id="aQ" type="search" placeholder="Nome, alias ou texto" value="${esc(MS.actQ)}" autocomplete="off">${ic('search',18)}</span>${ssel('aCat','Categoria',cats,MS.actCat)}${ssel('aMot','Motivação',mots,MS.actMot)}${ssel('aAttr','Atribuição',attrs,MS.actAttr)}${ssel('aTtp','Técnica',ttps.map(t=>t[0]),MS.actTtp)}<span class="pane-sub">Setor, região e confiança numérica: não registrados na curadoria.</span></div>
 <div class="legend-row"><span class="tagx a-conf">Confirmada</span><span class="tagx a-rep">Reportada</span><span class="tagx a-hyp">Hipótese</span><span class="tagx a-none">Indisponível</span><span class="pane-sub">classificação lida do texto de atribuição da curadoria</span></div>
 <p class="vcount"><b>${list.length}</b> de ${all.length} perfis</p>
 <div class="card-grid">${list.map(x=>{const [at,ac]=actAttr(x),[mot,mk]=actMot(x);return `<article class="acard row" tabindex="0" data-k="${esc(x.n)}" aria-label="${esc(actName(x))}"><div class="ac-top"><h3>${esc(actName(x))}</h3>${ic('chev',20)}</div>${actAliases(x).length?`<p class="ac-al">aka ${esc(actAliases(x).join(', '))}</p>`:''}<div class="ac-tags"><span class="tagx tag-en">${esc(x.type)}</span><span class="tagx ${ac}">${esc(at)}</span></div><dl class="ac-dl"><dt>Motivação</dt><dd>${esc(mot)}${mk==='hipótese'?' <span class="muted">(hipótese)</span>':''}</dd><dt>Técnicas</dt><dd>${(x.ttp||[]).slice(0,3).map(t=>`<code>${esc(ttpId(t))}</code>`).join(' ')||'—'}${(x.ttp||[]).length>3?` <span class="muted">+${x.ttp.length-3}</span>`:''}</dd><dt>Revisão</dt><dd>curadoria geral ${esc(plainDate(C.updated))}</dd></dl><p class="ac-st">${ic('doc',14)}Curadoria manual · revisão individual não registrada</p></article>`}).join('')||'<p class="empty">Nenhum perfil para os filtros.</p>'}</div>`;
 const re=()=>{saveMS();mActors();bindFt();applyBars()};
 $('aQ').oninput=e=>{MS.actQ=e.target.value;clearTimeout(mActors.t);mActors.t=setTimeout(()=>{re();const q=$('aQ');q.focus();q.setSelectionRange(q.value.length,q.value.length)},250)};
 [['aCat','actCat'],['aMot','actMot'],['aAttr','actAttr'],['aTtp','actTtp']].forEach(([id,k])=>$(id).onchange=e=>{MS[k]=e.target.value;re();$(id).focus()});
 $('m-actors').querySelectorAll('.acard').forEach(c=>{const x=all.find(y=>y.n===c.dataset.k);const go=()=>openActor(x,c);c.onclick=go;c.onkeydown=e=>{if(e.target===c&&(e.key==='Enter'||e.key===' ')){e.preventDefault();go()}}});
 actorsAttack();
}
// E3 — catálogo MITRE ATT&CK (referência curada, versionada e atribuída)
const ATK_SIN={brasil:'Brasil / América Latina',bancario:'Setor financeiro',ransomware:'Ransomware',telecom:'Telecomunicações'};
function actorsAttack(){
 if(!ATK||!(ATK.groups||[]).length)return;
 const sel=MS.atkSin||'';const q=(MS.atkQ||'').trim().toLowerCase();
 const gs=ATK.groups.filter(g=>(!sel||(g.sinais||[]).includes(sel))&&(!q||[g.name,...(g.aliases||[]),g.id,...(g.software||[])].join(' ').toLowerCase().includes(q)));
 const cnt=k=>ATK.groups.filter(g=>(g.sinais||[]).includes(k)).length;
 const sec=document.createElement('section');sec.className='pane atk-cat';
 sec.innerHTML=`${secH('Catálogo MITRE ATT&CK',`${ATK.groups.length} grupos · versão ${esc(ATK.version||'?')} · referência curada, não feed de incidentes`)}
 <div class="ftools open" role="search"><span class="selectish"><label class="sr-only" for="atkQ">Buscar grupo, alias ou software</label><input id="atkQ" type="search" placeholder="Grupo, alias, G-ID ou software" value="${esc(MS.atkQ||'')}" autocomplete="off">${ic('search',18)}</span>
 <span class="selectish sm"><label class="sr-only" for="atkSin">Sinal</label><select id="atkSin"><option value="">Todos os grupos</option>${Object.entries(ATK_SIN).map(([k,t])=>`<option value="${k}"${sel===k?' selected':''}>${esc(t)} (${cnt(k)})</option>`).join('')}</select>${ic('chevd',18)}</span></div>
 <p class="vcount"><b>${gs.length}</b> de ${ATK.groups.length} grupos</p><ul class="aff atk">${gs.slice(0,30).map(atkRow).join('')}</ul>${gs.length>30?`<p class="muted small">Mostrando 30 de ${gs.length}; refine a busca.</p>`:''}
 <p class="muted small">${esc(ATK.nota||'')} ${esc(ATK.criterio_atualizacao||'')}</p>${atkLic()}`;
 $('m-actors').appendChild(sec);
 const re=()=>{saveMS();mActors();bindFt()};
 $('atkSin').onchange=e=>{MS.atkSin=e.target.value;re();$('atkSin').focus()};
 $('atkQ').oninput=e=>{MS.atkQ=e.target.value;clearTimeout(actorsAttack.t);actorsAttack.t=setTimeout(()=>{re();const i=$('atkQ');i.focus();i.setSelectionRange(i.value.length,i.value.length)},250)};
}

// ---------------- IOC Intelligence ----------------
const IOC_TYPE_PT=t=>({'ip:port':'IPv4:porta',ipv4:'IPv4',ipv6:'IPv6',domain:'Domínio',url:'URL',md5_hash:'MD5',md5:'MD5',sha1_hash:'SHA-1',sha1:'SHA-1',sha256_hash:'SHA-256',sha256:'SHA-256'}[String(t||'').toLowerCase()]||String(t||'N/D'));
function iocRows(){const off=groupSuspended(IOC_SRCS());if(off)return [];const q=MS.iocQ.trim().toLowerCase();
 const r=D.iocs.filter(o=>inP(o.first||o.last)&&(!MS.iocT||IOC_TYPE_PT(o.t)===MS.iocT)&&(!MS.iocSrc||o.src===MS.iocSrc)&&(!MS.iocFam||o.fam===MS.iocFam)&&(!q||[o.v,defang(o.v,o.t),o.fam,o.src,o.ctx].join(' ').toLowerCase().includes(q)));
 const k=MS.iocSort.k,d=MS.iocSort.d;return r.sort((a,b)=>String(a[k]||'').localeCompare(String(b[k]||''))*d)}
const IOC_COLS=[['Indicador (defanged)',o=>defang(o.v,o.t)],['Tipo',o=>IOC_TYPE_PT(o.t)],['Fonte',o=>o.src||''],['Primeira observação',o=>o.first||''],['Última observação',o=>o.last||''],['Família',o=>o.fam||''],['Estado',()=>'não informado pela fonte'],['Confiança',o=>o.conf||'N/D']];
function openIoc(o,origin){
 showPanel(defang(o.v,o.t),`<span class="tagx tag-en">${esc(IOC_TYPE_PT(o.t))}</span> <span class="tagx tag-en">${esc(o.src||'')}</span>`,
  psec('Indicador',`<p><code class="ioc-v">${esc(defang(o.v,o.t))}</code></p><button type="button" class="btn btn-sm" id="iocCopy">Copiar (defanged)</button><p class="muted">Exibido em formato neutralizado; não é um link e não é acessado pela plataforma.</p>`)+
  psec('Contexto documentado',dl2({'Contexto':esc(o.ctx||'não informado'),'Família relacionada':esc(o.fam||'não informada'),'Confiança':esc(o.conf||'N/D')}))+
  psec('Origem e validade',dl2({'Fonte':esc(o.src||'—'),'Primeira observação':fdt(o.first),'Última observação':fdt(o.last),'Estado':'não informado pela fonte (expiração e revogação não publicadas)'}))+
  psec('Evidências e referência',`<div class="refs">${o.ref?aExt(o.ref,'Registro na fonte'):'<span class="muted">Sem referência publicada.</span>'}</div>`)+
  psec('Limitações',`<ul class="limits"><li>Indicadores históricos não indicam atividade atual.</li><li>Infraestrutura compartilhada (CDN, hospedagem, nuvem) pode gerar falsos positivos.</li><li>Nenhuma consulta externa é feita a partir desta tela.</li></ul>`)+
  psec('Recomendações de investigação',`<ul class="limits"><li>Procurar o indicador nos seus próprios logs (proxy, DNS, EDR, firewall) dentro da janela de observação.</li><li>Validar o contexto antes de bloquear; não bloquear automaticamente infraestrutura compartilhada.</li></ul>`),origin);
 $('iocCopy').onclick=()=>copy(defang(o.v,o.t),'Indicador copiado (defanged)');
}
function mIocs(){
 const off=groupSuspended(IOC_SRCS());
 const head=modHead('IOC Intelligence','Consulta defensiva de indicadores de comprometimento. Valores sempre neutralizados (defanged), sem links e sem consultas externas.',ic('iocs',28));
 const safety=`<section class="pane method">${secH('Como esta central trata indicadores')}<ul class="checks"><li>Indicadores exibidos e copiados em formato neutralizado (defanged); URLs maliciosas nunca viram links.</li><li>A pesquisa é local, no navegador; nada do que você digita é enviado para fora.</li><li>Indicadores históricos não comprovam atividade atual; não recomendamos bloqueio automático de infraestrutura compartilhada.</li><li>Exportação CSV com proteção contra fórmulas e valores neutralizados.</li></ul></section>`;
 if(off){
  if(HIDDEN()){$('m-iocs').innerHTML=head+`<section class="pane">${secH('Escopo atual')}<p>Este módulo está temporariamente fora do menu: ainda não há fonte de indicadores com uso público autorizado. Quando houver, os indicadores aparecerão aqui neutralizados (defanged), com origem e data.</p></section><div class="work">${safety.replace('pane method','pane method span12')}</div>`;return}
  $('m-iocs').innerHTML=head+suspHero('Indicadores temporariamente indisponíveis','Não há fonte de indicadores ativa nesta distribuição; por isso não há totais nem tabela, e nada é apresentado como zero.')+`<div class="work">${safety.replace('pane method','pane method span12')}</div>`;return}
 const rows=iocRows(),allp=D.iocs.filter(o=>inP(o.first||o.last));const g=nowGen();
 const types=[...new Set(D.iocs.map(o=>IOC_TYPE_PT(o.t)))].sort(),srcs=[...new Set(D.iocs.map(o=>o.src).filter(Boolean))].sort(),fams=[...new Set(D.iocs.map(o=>o.fam).filter(x=>x&&x!=='N/D'))].sort();
 const th=(k,label)=>`<th scope="col" aria-sort="${MS.iocSort.k===k?(MS.iocSort.d>0?'ascending':'descending'):'none'}"><button type="button" data-isort="${k}">${esc(label)}<span class="sorti" aria-hidden="true">${MS.iocSort.k===k?(MS.iocSort.d>0?'▲':'▼'):'↕'}</span></button></th>`;
 $('m-iocs').innerHTML=head+`<div class="kpis">${kpiS('k-kev','iocs','IOCs no período',allp.length,esc(perTxt()))}${kpiS('k-adv','clock','Recentes (24 h)',allp.filter(o=>(g-parseD(o.first||o.last))/864e5<=1).length,'primeira observação')}${kpiS('k-crit','grid','Tipos',types.length,esc(types.join(', ')))}${kpiS('k-sub','warn','Expirados/revogados','não informado',"a fonte não publica",true)}</div>
 <div class="work"><section class="pane span6">${secH('Distribuição por tipo')}${hbarsS(countBy(allp,o=>IOC_TYPE_PT(o.t)))}</section><section class="pane span6">${secH('Distribuição por fonte')}${hbarsS(countBy(allp,o=>o.src))}</section></div>
 ${ftTgl()}<div class="ftools ftc${MS.ftOpen?' open':''}" id="ftc" role="search"><span class="selectish"><label class="sr-only" for="iq">Buscar indicador</label><input id="iq" type="search" placeholder="Buscar valor, família, contexto" value="${esc(MS.iocQ)}" autocomplete="off">${ic('search',18)}</span>${ssel('it','Tipo',types,MS.iocT)}${ssel('iSrc','Fonte',srcs,MS.iocSrc)}${ssel('iFam','Família',fams,MS.iocFam)}</div>
 <p class="vcount"><b>${rows.length}</b> indicador(es) no recorte · confiança e estado conforme a fonte</p>
 <div class="tbl-wrap"><table class="vt it" id="tI"><thead><tr>${th('v','Indicador')}${th('t','Tipo')}${th('src','Fonte')}${th('first','Primeira obs.')}${th('last','Última obs.')}${th('fam','Família')}<th scope="col">Estado</th><th scope="col">Confiança</th><th scope="col"><span class="sr-only">Copiar</span></th></tr></thead><tbody>${rows.slice(0,600).map((o,i)=>`<tr class="row" tabindex="0" data-k="ioc-${i}"><td class="c-ioc"><code>${esc(defang(o.v,o.t))}</code></td><td>${esc(IOC_TYPE_PT(o.t))}</td><td>${esc(o.src||'')}</td><td class="c-date">${fdt(o.first)}</td><td class="c-date">${fdt(o.last)}</td><td>${esc(o.fam||'—')}</td><td class="muted">não informado</td><td>${esc(o.conf||'N/D')}</td><td><button type="button" class="icon-btn sm" data-c="${i}" aria-label="Copiar indicador (defanged)">${ic('doc',16)}</button></td></tr>`).join('')||`<tr><td colspan="9" class="empty">Nenhum indicador no recorte.</td></tr>`}</tbody></table></div>`+`<div class="work">${safety.replace('pane method','pane method span12')}</div>`;
 const re=()=>{saveMS();mIocs();bindFt();applyBars();renderExport()};
 $('iq').oninput=e=>{MS.iocQ=e.target.value;clearTimeout(mIocs.t);mIocs.t=setTimeout(()=>{re();const q=$('iq');q.focus();q.setSelectionRange(q.value.length,q.value.length)},250)};
 [['it','iocT'],['iSrc','iocSrc'],['iFam','iocFam']].forEach(([id,k])=>$(id).onchange=e=>{MS[k]=e.target.value;re();$(id).focus()});
 $('m-iocs').querySelectorAll('[data-isort]').forEach(b=>b.onclick=()=>{const k=b.dataset.isort;MS.iocSort={k,d:MS.iocSort.k===k?-MS.iocSort.d:1};re();$('m-iocs').querySelector(`[data-isort="${k}"]`).focus()});
 $('m-iocs').querySelectorAll('[data-c]').forEach(b=>b.onclick=e=>{e.stopPropagation();const o=rows[+b.dataset.c];copy(defang(o.v,o.t),'Indicador copiado (defanged)')});
 $('m-iocs').querySelectorAll('tr.row').forEach(tr=>{const o=rows[+tr.dataset.k.slice(4)];const go=()=>openIoc(o,tr);tr.onclick=e=>{if(e.target.closest('button'))return;go()};tr.onkeydown=e=>{if(e.target===tr&&(e.key==='Enter'||e.key===' ')){e.preventDefault();go()}}});
}

// ---------------- Brazil Cyber Threat Monitor ----------------
const BR_SVG='<svg class="br-map" viewBox="0 0 100 100" aria-hidden="true" focusable="false"><path d="M38 6l9 3 6-2 4 5 9 1 5 6 10 3 4 8-2 6 6 4-3 9-7 4-3 9-6 6-2 8-7 6-8 2-5 7-6-2 2-9-6-5 1-8-7-6-6-1-5-7 2-8-6-6 1-8 7-3 4-7 8-2 2-7z" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linejoin="round"/><circle cx="58" cy="58" r="2.6" fill="currentColor"/></svg>';
const BR_CLASSES=[['Alvo brasileiro confirmado','A fonte confirma que organizações no Brasil foram alvo.'],['Impacto brasileiro reportado','A fonte relata impacto em organizações ou usuários no Brasil.'],['Infraestrutura localizada no Brasil','Indicadores ou serviços hospedados no Brasil, sem prova de alvo nacional.'],['Ameaça potencialmente relevante ao Brasil','Tecnologia, setor ou marca usados no Brasil; relevância, não ataque.'],['Origem brasileira da informação','Publicação de fonte nacional; não comprova ataque ao Brasil.']];
function brItems(){
 const out=[];((C&&C.actors)||[]).filter(a=>/brasil/i.test(a.type+' '+a.conf)).forEach(a=>out.push({t:actName(a),kind:'Perfil de ator (curadoria)',cls:'Impacto brasileiro reportado',why:`Curadoria: “${a.type}”; ${a.conf}. Fonte: ${(()=>{try{return new URL(a.src).hostname}catch(e){return 'não informada'}})()}.`,actor:a}));
 ((C&&C.hunting)||[]).filter(h=>/\bBB\b|brasil/i.test(h.t)).forEach(h=>out.push({t:h.t,kind:'Cenário de hunting (curadoria)',cls:'Ameaça potencialmente relevante ao Brasil',why:'Cenário voltado a um serviço bancário brasileiro citado na curadoria; relevância, sem confirmação de alvo no seu ambiente.',hunt:h}));
 if(!groupSuspended(RSS_SRCS()))D.news.filter(n=>n.br&&inP(n.date)).forEach(n=>out.push({t:n.title,kind:'Notícia ('+(n.feed||'')+')',cls:'Origem brasileira da informação',why:'Sinal de relevância (heurística do coletor: termos ou fonte nacional); não comprova ataque ao Brasil.',news:n}));
 return out}
// E3 — Lente Brasil & Telecom: só indicadores com dado; critério publicado; sem cartões previstos nem cadeados
const TEL_ORD=['CPE / roteador de acesso','Borda / VPN / firewall','Núcleo / equipamento de operadora','DNS / BGP / roteamento','OSS / BSS / gestão de rede'];
function mBrasilLente(){
 const vs=D.vulns.filter(v=>inP(v.kev||v.pub));const tel=vs.filter(v=>(v.lente||{}).telecom).sort(prioCmp);const brv=vs.filter(v=>(v.lente||{}).brasil).sort(prioCmp);
 const nbr=D.news.filter(n=>(n.lente||{}).brasil&&inP(n.date)),ntel=D.news.filter(n=>(n.lente||{}).telecom&&inP(n.date));
 const gBr=ATK?ATK.groups.filter(g=>(g.sinais||[]).includes('brasil')):[],gTel=ATK?ATK.groups.filter(g=>(g.sinais||[]).includes('telecom')):[],fam=ATK?ATK.br_banking_families||[]:[];
 const items=brItems();const byCat=TEL_ORD.map(c=>[c.split(' / ')[0],tel.filter(v=>v.lente.telecom.includes(c)).length]).filter(x=>x[1]);
 const kp=[kpiS('k-p1','vulns','Telecom e rede',tel.length,'CVEs em tecnologias de operadora/borda · '+esc(perTxt())),kpiS('k-kev','check','Exploradas (KEV)',tel.filter(v=>v.kev).length,'entre as de telecom e rede'),
  brv.length?kpiS('k-adv','brasil','Base instalada no Brasil',brv.length,'fornecedor com presença relevante'):'',ATK?kpiS('k-crit','actors','Grupos com atuação no Brasil',gBr.length,'documentados no MITRE ATT&CK'):'',fam.length?kpiS('k-ok','iocs','Trojans bancários (BR)',fam.length,'famílias documentadas'):''].filter(Boolean);
 const vrow=v=>`<li class="r-row">${cveBtn(v)}${pb(v.prio)}<span class="ell">${esc(prodLbl(v))}</span><span class="muted small">${v.kev?'KEV · ':''}${esc((v.lente.telecom||[]).map(t=>t.split(' / ')[0]).join(' · '))}</span></li>`;
 $('m-brasil').innerHTML=`<div class="br-band">${BR_SVG}<div><p class="mh-k">Lente Brasil & Telecom</p><h2 class="br-h">Relevância para o Brasil e para operadoras</h2><p class="mh-l">Classificação IntelSecOps sobre dado aberto, com critério publicado. É uma lente, não um feed: não indica que o seu ambiente esteja afetado.</p></div></div>
 <div class="kpis">${kp.join('')}</div>
 <div class="work"><section class="pane span8">${secH('Vulnerabilidades em tecnologias de telecom e rede','casamento por fabricante, produto e CPE — nunca por texto livre')}${tel.length?`<ul class="rows">${tel.slice(0,12).map(vrow).join('')}</ul>${tel.length>12?`<p class="muted small">+${tel.length-12} no período (filtre em Vulnerabilidades).</p>`:''}`:'<p class="empty">Nenhuma vulnerabilidade classificada como telecom/rede no período.</p>'}</section>
 <section class="pane span4">${secH('Por categoria técnica')}${byCat.length?hbarsS(byCat):'<p class="empty">Sem itens no período.</p>'}<p class="ab-note">Categorias: CPE/roteador de acesso (TR-069/CWMP, ONT), borda/VPN/firewall, núcleo de operadora (IMS/EPC/5G core, SS7/Diameter/GTP), DNS/BGP e OSS/BSS. Obrigações de segurança das prestadoras: Anatel, Resolução 740/2020.</p></section>
 ${brv.length?`<section class="pane span12">${secH('Fornecedores com base instalada relevante no Brasil','dois sinais independentes, um deles específico do Brasil')}<ul class="rows">${brv.slice(0,10).map(vrow).join('')}</ul></section>`:''}
 ${fam.length?`<section class="pane span6">${secH('Trojans bancários com alvo no Brasil','MITRE ATT&CK · famílias documentadas ≠ prevalência atual')}<ul class="aff atk">${fam.map(f=>`<li><b>${aExt(f.url,f.name)}</b> <span class="muted">${esc(f.id||'')}</span>${(f.aliases||[]).length?` <span class="muted small">aka ${esc(f.aliases.join(', '))}</span>`:''}<br><span class="small">${esc(f.resumo_attack||'')}</span></li>`).join('')}</ul>${atkLic()}</section>`:''}
 ${gBr.length?`<section class="pane span6">${secH('Grupos com atuação documentada no Brasil ou na América Latina','MITRE ATT&CK · menção no texto do próprio catálogo')}<ul class="aff atk">${gBr.map(atkRow).join('')}</ul></section>`:''}
 ${gTel.length?`<section class="pane span12">${secH('Grupos com alvo documentado em telecomunicações','MITRE ATT&CK')}<p class="small">${gTel.map(g=>aExt(g.url,g.name)).join(' · ')}</p></section>`:''}
 ${nbr.length||ntel.length?`<section class="pane span12">${secH('Avisos com relevância nacional ou de telecom','título e link da fonte')}<ul class="alist">${[...nbr,...ntel.filter(n=>!nbr.includes(n))].slice(0,8).map(n=>`<li>${ic('doc',22,'aico')}<div><span class="at">${aExt(n.link,n.title)}</span><span class="ad">${esc(n.feed||n._src||'')} · ${esc(plainDate(n.date))}</span></div><span></span></li>`).join('')}</ul></section>`:''}
 ${items.length?`<section class="pane span12">${secH('Curadoria manual com relação ao Brasil',`${items.length} item(ns)`)}<ul class="br-items">${items.map((x,i)=>`<li><div class="bi-top"><span class="tagx tag-cls">${esc(x.cls)}</span><span class="muted">${esc(x.kind)}</span></div><b>${x.news?aExt(x.news.link,x.t):esc(x.t)}</b></li>`).join('')}</ul></section>`:''}
 <section class="pane span12">${secH('Tipos de relação com o Brasil e com telecom','cada item recebe um único tipo; nenhum equivale a ataque confirmado')}<table class="vt rel-t"><thead><tr><th scope="col">Tipo</th><th scope="col">Base</th><th scope="col">Itens</th></tr></thead><tbody>
 <tr><td>Ameaça com atuação documentada no Brasil</td><td>MITRE ATT&CK (menção no próprio catálogo)</td><td class="num">${gBr.length}</td></tr>
 <tr><td>Associação histórica (famílias bancárias)</td><td>MITRE ATT&CK</td><td class="num">${fam.length}</td></tr>
 <tr><td>Vulnerabilidade potencialmente relevante para telecom</td><td>produto de telecom/borda + exploração confirmada ou CVSS ≥ 7</td><td class="num">${tel.filter(v=>/potencialmente/.test(v.lente.relacao||'')).length}</td></tr>
 <tr><td>Produto utilizado no setor de telecomunicações</td><td>demais itens da categoria técnica</td><td class="num">${tel.filter(v=>!/potencialmente/.test(v.lente.relacao||'')).length}</td></tr>
 <tr><td>Campanha direcionada ao Brasil</td><td>aviso oficial nacional que cita o Brasil</td><td class="num">${nbr.filter(n=>/campanha/.test(n.lente.relacao||'')).length}</td></tr>
 <tr><td>Incidente confirmado no Brasil</td><td>somente divulgação oficial (vítima, regulador, governo)</td><td class="num">${0}</td></tr></tbody></table>
 <p class="ab-note">Uma vulnerabilidade em equipamento de rede indica exposição potencial do setor; não representa ataque contra uma operadora brasileira.</p></section>
 <section class="pane span12 method">${secH('Critério de classificação (publicado)')}<ul class="checks"><li><b>Telecom:</b> categoria técnica identificada nos campos fabricante, produto, pacote ou CPE.</li><li><b>Brasil:</b> pontuação ≥ 3 com dois sinais independentes (fornecedor com base instalada relevante no país; setor regulado; exploração confirmada); fonte nacional oficial vale 2.</li><li>Lista de termos ambíguos excluída; atribuição a ator sempre com revisão humana.</li><li>Ainda sem fonte pública autorizada: comunicados oficiais nacionais, estatísticas de phishing e vazamentos. Esses indicadores não aparecem até haver dado.</li></ul><p class="muted small">Versão do critério: ${esc(((tel[0]||brv[0]||{}).lente||{}).versao||'lente-2026-12-22')}.</p></section></div>`;
 bindOpen($('m-brasil'));
}
function mBrasil(){
 if(HIDDEN()||L6)return mBrasilLente();
 const items=brItems(),newsOff=groupSuspended(RSS_SRCS()),rwOff=RW_OFF();
 const ind=[['Alertas relacionados ao Brasil',newsOff?'sem fonte ativa':D.news.filter(n=>n.br&&inP(n.date)).length],['Comunicados oficiais nacionais','sem fonte ativa'],['Ransomware relacionado ao Brasil',rwOff?'sem fonte ativa':'ver Ransomware'],['Phishing',newsOff?'sem fonte ativa':D.news.filter(n=>n.br&&(n.cats||[]).includes('Phishing')).length],['Trojans bancários',newsOff?'sem fonte ativa':D.news.filter(n=>n.br&&(n.cats||[]).includes('Trojan bancário')).length],['Vazamentos reportados',newsOff?'sem fonte ativa':D.news.filter(n=>n.br&&(n.cats||[]).includes('Vazamento')).length],['Setor financeiro',newsOff?'sem fonte ativa':'—'],['Setor público',newsOff?'sem fonte ativa':'—'],['Telecomunicações',newsOff?'sem fonte ativa':D.news.filter(n=>n.br&&n.telecom).length],['Infraestrutura crítica',newsOff?'sem fonte ativa':'—']];
 const sectors=['Governo','Telecomunicações','Instituições financeiras','Saúde','Educação','Energia','Transportes','Tecnologia','Infraestrutura crítica'];
 const future=[['Comunicados oficiais nacionais','planejada, não ativa'],['Comunicados oficiais de fabricantes','planejada, não ativa']];
 $('m-brasil').innerHTML=`<div class="br-band">${BR_SVG}<div><p class="mh-k">Brazil Cyber Threat Monitor</p><h2 class="br-h">Cenário de ameaças para o Brasil</h2><p class="mh-l">Relevância para organizações brasileiras com classificação metodológica explícita. Sem mapas em tempo real e sem associações inventadas.</p></div><span class="flag f-partial">${ic('warn',14)}Cobertura nacional limitada</span></div>
 <div class="work"><section class="pane span8">${secH('Indicadores previstos','estado real de cada indicador; nada é apresentado como zero sem fonte')}<div class="ind-grid">${ind.map(([k,v])=>`<div class="ind ${typeof v==='number'?'on':'off'}"><span class="ind-k">${esc(k)}</span><span class="ind-v">${typeof v==='number'?esc(v):`${esc(v)}`}</span></div>`).join('')}</div></section>
 <section class="pane span4">${secH('Classificação regional')}<ol class="cls-list">${BR_CLASSES.map(([k,d])=>`<li><b>${esc(k)}</b><span>${esc(d)}</span></li>`).join('')}</ol><p class="ab-note">Idioma português, domínio .br ou fonte nacional são sinais de relevância e não comprovam, sozinhos, um ataque direcionado ao Brasil.</p></section>
 <section class="pane span12">${secH('Itens com relação ao Brasil',`${items.length} item(ns) · curadoria manual${newsOff?'':' e notícias'}`)}${items.length?`<ul class="br-items">${items.map((x,i)=>`<li><div class="bi-top"><span class="tagx tag-cls">${esc(x.cls)}</span><span class="muted">${esc(x.kind)}</span></div><b>${x.news?aExt(x.news.link,x.t):esc(x.t)}</b><p class="bi-why"><span>Motivo da classificação:</span> ${esc(x.why)}</p>${x.actor?`<button type="button" class="linkish" data-bra="${i}">Abrir perfil</button>`:''}${x.hunt?`<a class="linkish" href="#hunt">Ver no Threat Hunting</a>`:''}</li>`).join('')}</ul>`:'<p class="empty">Nenhum item com relação documentada ao Brasil nos dados autorizados.</p>'}</section>
 <section class="pane span6">${secH('Setores de interesse','monitoramento por setor depende das fontes nacionais')}<div class="sec-grid">${sectors.map(s=>`<span class="sec-chip">${esc(s)}<small>sem dados autorizados</small></span>`).join('')}</div></section>
 <section class="pane span6">${secH('Fontes estratégicas futuras','registro de planejamento; nenhuma ativação nesta entrega')}<ul class="fut">${future.map(([k,v])=>`<li><b>${esc(k)}</b><span>${esc(v)}</span></li>`).join('')}</ul></section></div>`;
 $('m-brasil').querySelectorAll('[data-bra]').forEach(b=>b.onclick=()=>openActor(items[+b.dataset.bra].actor,b));
}

// ---------------- Technology Watchlist ----------------
const W_GENERIC=['Fortinet FortiOS','Palo Alto PAN-OS','Cisco IOS XE','Ivanti Connect Secure','Citrix NetScaler','VMware vCenter','Microsoft Exchange','Microsoft Windows','Atlassian Confluence','Apache'];
const W_DEFAULT=()=>[...(D.config?.watchlist||W_GENERIC)];
// Metadados públicos e genéricos (fabricante, categoria) só da watchlist genérica de exemplo. Termos que o
// visitante acrescenta no navegador ficam "não classificados"; nada da infraestrutura de nenhum cliente é distribuído.
const W_META={'Fortinet FortiOS':['Fortinet','Rede e perímetro'],'Fortinet':['Fortinet','Rede e perímetro'],'Palo Alto PAN-OS':['Palo Alto Networks','Rede e perímetro'],'PAN-OS':['Palo Alto Networks','Rede e perímetro'],'Cisco IOS XE':['Cisco','Rede e perímetro'],'Cisco':['Cisco','Rede e perímetro'],'Ivanti Connect Secure':['Ivanti','Acesso remoto'],'Ivanti':['Ivanti','Acesso remoto'],'Citrix NetScaler':['Cloud Software Group (Citrix)','Acesso remoto'],'NetScaler':['Cloud Software Group (Citrix)','Acesso remoto'],'VMware vCenter':['Broadcom (VMware)','Virtualização'],'VMware':['Broadcom (VMware)','Virtualização'],'Microsoft Exchange':['Microsoft','E-mail'],'Exchange':['Microsoft','E-mail'],'Microsoft Windows':['Microsoft','Sistema operacional'],'Windows':['Microsoft','Sistema operacional'],'Atlassian Confluence':['Atlassian','Colaboração'],'Linux':['Linux','Sistema operacional'],'Apache':['Apache Software Foundation','Servidores e aplicações']};
const wMeta=t=>W_META[t]||['não classificado','não classificada'];
function wStats(t){const hv=D.vulns.filter(v=>vHit(v,t)&&inP(v.kev||v.pub));const pc={P1:0,P2:0,P3:0,P4:0};hv.forEach(v=>pc[v.prio]=(pc[v.prio]||0)+1);
 return {hv,pc,kev:hv.filter(v=>v.kev).length,last:hv.map(v=>v.pub).filter(Boolean).sort().pop()||null}}
function mWatch(){
 if(!Array.isArray(watch))watch=W_DEFAULT();
 const st=watch.map(t=>({t,...wStats(t)}));const q=MS.wQ.trim().toLowerCase();
 const vis=st.filter(x=>!q||(x.t+' '+wMeta(x.t).join(' ')).toLowerCase().includes(q));
 const allHits=new Set(st.flatMap(x=>x.hv.map(v=>v.cve)));const g=nowGen();
 const byHits=(a,b)=>b.hv.length-a.hv.length||a.t.localeCompare(b.t,'pt-BR');const nc=k=>/^não classificad/.test(k);const gh=arr=>arr.reduce((s,x)=>s+x.hv.length,0);
 const groups=MS.wGroup==='none'?[['',[...vis].sort(byHits)]]:Object.entries(vis.reduce((m,x)=>{const k=MS.wGroup==='vendor'?wMeta(x.t)[0]:wMeta(x.t)[1];(m[k]=m[k]||[]).push(x);return m},{})).map(([k,a])=>[k,a.sort(byHits)]).sort((a,b)=>nc(a[0])-nc(b[0])||gh(b[1])-gh(a[1])||a[0].localeCompare(b[0],'pt-BR'));
 const card=x=>{const [ven,cat]=wMeta(x.t);return `<article class="wcard${x.hv.length?' hit':''}"><div class="wc-top"><div><h3>${esc(x.t)}</h3><p class="muted">${esc(ven)} · ${esc(cat)}</p></div><button type="button" class="icon-btn sm" data-wrm="${esc(x.t)}" aria-label="Remover ${esc(x.t)} da watchlist">✕</button></div>
  <div class="wc-n"><span class="num">${x.hv.length}</span><span>correspondência${x.hv.length===1?'':'s'} no período</span></div>
  <div class="wc-p">${['P1','P2','P3','P4'].map(p=>`<span class="wp ${p}${x.pc[p]?'':' z'}"><b>${p}</b>${x.pc[p]}</span>`).join('')}</div>
  <dl class="ac-dl"><dt>No KEV</dt><dd>${x.kev}</dd><dt>Última publicação</dt><dd>${x.last?fDate(x.last):'—'}</dd></dl>
  ${x.hv.length?`<button type="button" class="btn btn-sm wc-go" data-wgo="${esc(x.t)}">Ver registros ${ic('arrow',16)}</button>`:'<p class="muted wc-none">Nenhuma correspondência no período.</p>'}</article>`};
 $('m-watch').innerHTML=modHead('Technology Watchlist','Acompanhamento das tecnologias que importam para você. A lista fica só neste navegador e não altera a prioridade global.',ic('watch',28))+
 `<div class="kpis">${kpiS('k-kev','watch','Tecnologias monitoradas',watch.length,'lista local deste navegador')}${kpiS('k-p1','alert','Com correspondência P1',st.filter(x=>x.pc.P1).length,esc(perTxt()))}${kpiS('k-crit','vulns','Vulnerabilidades relacionadas',allHits.size,'CVEs distintas')}${kpiS('k-adv','layers','Registros no KEV',new Set(st.flatMap(x=>x.hv.filter(v=>v.kev).map(v=>v.cve))).size,'CVEs distintas')}${kpiS('k-ok','clock','Correspondências recentes',new Set(st.flatMap(x=>x.hv.filter(v=>(g-parseD(v.kev||v.pub))/864e5<=3).map(v=>v.cve))).size,'últimos 3 dias da coleta')}</div>
 <div class="ftools wtools"><form id="wAdd" class="w-add"><label class="sr-only" for="wNew">Adicionar tecnologia</label><input id="wNew" type="text" maxlength="60" placeholder="Adicionar tecnologia (ex.: Citrix)" autocomplete="off"><button type="submit" class="btn btn-primary btn-sm">Adicionar</button></form>
  <span class="selectish"><label class="sr-only" for="wQ">Pesquisar na watchlist</label><input id="wQ" type="search" placeholder="Pesquisar" value="${esc(MS.wQ)}" autocomplete="off">${ic('search',18)}</span>
  <span class="selectish sm"><label class="sr-only" for="wGroup">Organizar por</label><select id="wGroup"><option value="vendor"${MS.wGroup==='vendor'?' selected':''}>Organizar por fabricante</option><option value="cat"${MS.wGroup==='cat'?' selected':''}>Organizar por categoria</option><option value="none"${MS.wGroup==='none'?' selected':''}>Sem agrupamento</option></select>${ic('chevd',18)}</span>
  <button type="button" class="btn btn-sm" id="wReset">Restaurar padrão</button><span class="w-msg" id="wMsg" role="status"></span></div>
 <div class="legend-row w-legend"><span class="lg lg-mon">Tecnologia monitorada</span><span class="lg lg-hit">Correspondência encontrada (texto do registro)</span><span class="lg lg-ver">Versão potencialmente afetada: não avaliada</span><span class="lg lg-exp">Exposição confirmada: exige inventário do seu ambiente</span></div>
 ${groups.map(([k,arr])=>`${k?`<h3 class="sec-t">${esc(k)} <span class="muted">${arr.length}</span></h3>`:''}<div class="card-grid">${arr.map(card).join('')}</div>`).join('')||'<p class="empty">Nenhuma tecnologia corresponde à pesquisa.</p>'}
 <p class="ab-note">Uma correspondência significa que o nome da tecnologia aparece no registro público; não confirma vulnerabilidade no seu ambiente. A prioridade P1–P4 é global, calculada pelo coletor com a watchlist do servidor (${esc((D.config?.watchlist||[]).length)} tecnologias); esta lista local não a altera.</p>`;
 const msg=t=>{$('wMsg').textContent=t};
 $('wAdd').onsubmit=e=>{e.preventDefault();const v=$('wNew').value.replace(/\s+/g,' ').trim();if(!v)return;if(watch.some(w=>w.toLowerCase()===v.toLowerCase())){msg(`“${v}” já está na watchlist.`);return}watch.push(v);saveW();mWatch();applyBars();$('wNew').focus();msg(`“${v}” adicionada.`)};
 $('wQ').oninput=e=>{MS.wQ=e.target.value;saveMS();clearTimeout(mWatch.t);mWatch.t=setTimeout(()=>{mWatch();const q=$('wQ');q.focus();q.setSelectionRange(q.value.length,q.value.length)},250)};
 $('wGroup').onchange=e=>{MS.wGroup=e.target.value;saveMS();mWatch();$('wGroup').focus()};
 $('wReset').onclick=()=>{watch=W_DEFAULT();saveW();mWatch();$('wReset').focus();msg('Watchlist restaurada para o padrão.')};
 $('m-watch').querySelectorAll('[data-wrm]').forEach(b=>b.onclick=()=>{const t=b.dataset.wrm;watch=watch.filter(w=>w!==t);saveW();mWatch();msg(`“${t}” removida.`);const n=$('wNew');n&&n.focus()});
 $('m-watch').querySelectorAll('[data-wgo]').forEach(b=>b.onclick=()=>{F.t=b.dataset.wgo;F.v='';goVulns({base:'any'})});
}

// ---------------- Threat Hunting Center ----------------
// validação individual por consulta. Formato novo: h.queries[]; formato legado (h.q + h.tested)
// continua legível, mas o indicador legado de cenário nunca valida uma consulta.
const HQ_LBL={experimental:'Experimental',em_revisao:'Em revisão',validada_laboratorio:'Validada em laboratório',validada_ambiente_autorizado:'Validada em ambiente autorizado',revisao_pendente:'Revisão pendente',descontinuada:'Descontinuada'};
const HQ_ORDER=['experimental','em_revisao','revisao_pendente','validada_laboratorio','validada_ambiente_autorizado','descontinuada'];
const HQ_CLS={experimental:'tag-kevr',em_revisao:'tag-en',revisao_pendente:'tag-pend',validada_laboratorio:'tag-ok',validada_ambiente_autorizado:'tag-ok',descontinuada:'tag-off'};
const HQ_OK=new Set(['validada_laboratorio','validada_ambiente_autorizado']);
const HQ_ENV={laboratorio:'Laboratório',ambiente_autorizado:'Ambiente autorizado'};
const H_NOPLAT='Plataforma não especificada';
const hPlatCmp=(a,b)=>(a===H_NOPLAT)-(b===H_NOPLAT)||String(a).localeCompare(String(b),'pt-BR');   // ordem vem das próprias consultas; sem lista fixa de ferramentas
const H_LEG_PLAT=lbl=>{const l=String(lbl);const out=[];if(/defender/i.test(l))out.push('Microsoft Defender XDR');if(/sentinel/i.test(l))out.push('Microsoft Sentinel');if(/wazuh/i.test(l))out.push('Wazuh');if(/elastic/i.test(l))out.push('Elastic');if(/powershell/i.test(l))out.push('Microsoft Exchange (PowerShell)');if(/\bASA\b/.test(l))out.push('Cisco ASA (CLI)');if(/ESXi/i.test(l))out.push('VMware ESXi (shell)');return out.length?out:[null]};
const NUL=v=>v===undefined||v===null||v===''?null:v;
function hNorm(h,i){
 if(Array.isArray(h.queries))return Object.assign({},h,{id:h.id||`HS-${String(i+1).padStart(3,'0')}`,queries:h.queries.map((q,j)=>Object.assign({},q,{id:q.id||`${h.id||'HS'}-Q${j+1}`,label:String(q.label||''),code:String(q.code||'')})),legacy:false});
 const sid=`HS-${String(i+1).padStart(3,'0')}`;let n=0;
 const qs=(h.q||[]).flatMap(([label,code])=>H_LEG_PLAT(label).map(platform=>({id:`${sid}-Q${String(++n).padStart(2,'0')}`,scenario_id:sid,label:String(label),code:String(code),platform,language:null,query_version:null,state:'experimental'})));
 return Object.assign({},h,{id:sid,queries:qs,legacy:true,legacy_scenario_tested:!!h.tested});
}
const hAll=()=>(((C&&C.hunting)||[]).map(hNorm));
const isoDay=s=>{const d=parseD(s);return isNaN(d)?null:d};
// estado efetivo: validação exige evidência registrada, data e a MESMA versão da consulta; revisão vencida ou
// versão nova rebaixam para "revisão pendente"; estado desconhecido vira "experimental".
function qState(q,now){
 const st=HQ_LBL[q.state]?q.state:'experimental';
 if(!HQ_OK.has(st))return {st,why:st==='experimental'&&q.state&&!HQ_LBL[q.state]?'Estado não reconhecido; tratado como experimental.':''};
 if(!NUL(q.evidence_ref)||!NUL(q.validated_at))return {st:'experimental',why:'Sem evidência ou data de validação registradas; mantida como experimental.'};
 if(String(NUL(q.validated_version))!==String(NUL(q.query_version)))return {st:'revisao_pendente',why:`Validação registrada para a versão ${NUL(q.validated_version)??'não informada'}; a consulta está na versão ${NUL(q.query_version)??'não informada'}.`};
 const nr=q.next_review&&isoDay(q.next_review);if(nr&&nr<(now||Date.now()))return {st:'revisao_pendente',why:'Data da próxima revisão vencida.'};
 return {st,why:''};
}
const hPlatOf=q=>q.platform||H_NOPLAT;
const hPlats=h=>[...new Set(h.queries.map(hPlatOf))].sort(hPlatCmp);
const hTtps=h=>String(h.ttp||'').split(/,\s*/).map(s=>s.trim()).filter(Boolean);
const hQs=h=>h.queries.filter(q=>!MS.hPlat||hPlatOf(q)===MS.hPlat);
function hSummary(h){const qs=h.queries,sts=qs.map(q=>qState(q).st),ok=sts.filter(x=>HQ_OK.has(x)).length,pend=sts.includes('revisao_pendente');return {ok,n:qs.length,txt:!ok?(pend?`Revisão pendente: 0 de ${qs.length} validadas`:'Experimental'):ok===qs.length?'Validadas':`Parcial: ${ok} de ${qs.length} validadas`,cls:!ok?(pend?'tag-pend':'tag-kevr'):ok===qs.length?'tag-ok':'tag-en'}}
// realce de sintaxe local: só envolve tokens já escapados; o texto copiado é sempre o original
const HL_KW=/^(where|project|summarize|extend|join|let|union|take|top|sort|order|by|and|or|not|in|has|has_any|contains|startswith|endswith|matches|regex|count|distinct|ago|now|between|on|kind|inner|leftouter|render|parse|mv-expand|isnotempty|isempty|tolower|toupper|bin|make_set|dcount|arg_max|Get-[A-Za-z]+|Select-Object|Where-Object|Format-List|Format-Table|show|grep|esxcli|cat|find|AND|OR|NOT)$/;
const hl=code=>esc(code).split('\n').map(line=>{const m=/^(\s*)(\/\/|#)/.exec(line);if(m)return `<span class="hl-c">${line}</span>`;return line.replace(/(&quot;[^&]*?&quot;|&#39;[^&]*?&#39;)|([A-Za-z_][\w-]*)|(\b\d+[smhd]?\b)/g,(t,s,w,n)=>s?`<span class="hl-s">${s}</span>`:w?(HL_KW.test(w)?`<span class="hl-k">${w}</span>`:w):`<span class="hl-n">${n}</span>`)}).join('\n');
function hFiltered(){return hAll().filter(h=>prioOk(h.prio)&&(!MS.hTtp||hTtps(h).includes(MS.hTtp))&&hQs(h).length&&(!MS.hVal||hQs(h).some(q=>HQ_LBL[qState(q).st]===MS.hVal)))}
const fld=(k,v)=>`<div class="qf"><dt>${esc(k)}</dt><dd>${v===null||v===undefined||v===''?'<span class="muted">não registrado</span>':esc(String(v))}</dd></div>`;
function openHunt(h,origin){
 const plats=hPlats(h);let tab=MS.hPlat&&plats.includes(MS.hPlat)?MS.hPlat:plats[0];
 const render=()=>{const qs=h.queries.filter(q=>hPlatOf(q)===tab);
  $('hTabs').innerHTML=`<div class="tabs" role="tablist" aria-label="Plataformas">${plats.map(p=>`<button type="button" role="tab" id="ht-${esc(p.replace(/\W+/g,''))}" aria-selected="${p===tab}" tabindex="${p===tab?0:-1}" data-tab="${esc(p)}">${esc(p)}</button>`).join('')}</div>
  <div role="tabpanel">${qs.map((q,i)=>{const s=qState(q);return `<div class="qblock" data-qid="${esc(q.id)}"><div class="qb-h"><b>${esc(q.label)}</b><span class="tagx ${HQ_CLS[s.st]}" data-qstate="${s.st}">${esc(HQ_LBL[s.st])}</span></div>
  ${s.why?`<p class="muted qwhy">${esc(s.why)}</p>`:''}
  <dl class="qmeta">${fld('ID',q.id)}${fld('Plataforma',q.platform)}${fld('Linguagem',q.language)}${fld('Versão da consulta',q.query_version)}${fld('Versão validada',q.validated_version)}${fld('Tipo de ambiente',q.environment?(HQ_ENV[q.environment]||'não informado'):null)}${fld('Versão da plataforma',q.platform_version)}${fld('Data da validação',q.validated_at?plainDate(q.validated_at):null)}${fld('Evidência',NUL(q.evidence_ref)?'referência interna registrada (não publicada)':null)}${fld('Pré-requisitos de telemetria',q.telemetry_prereq)}${fld('Limitações',q.limitations)}${fld('Última revisão',q.last_review?plainDate(q.last_review):null)}${fld('Próxima revisão',q.next_review?plainDate(q.next_review):null)}</dl>
  <pre class="code" id="qc-${i}"><code>${hl(q.code)}</code></pre><div class="qb-a"><button type="button" class="btn btn-sm" data-qcopy="${i}">${ic('doc',16)}Copiar consulta</button><button type="button" class="btn btn-sm" data-qwrap="${i}" aria-pressed="false">Quebrar linhas</button><button type="button" class="btn btn-sm" data-qexp="${i}" aria-pressed="false">Expandir</button></div></div>`}).join('')}</div>`;
  $('hTabs').querySelectorAll('[data-tab]').forEach(b=>{b.onclick=()=>{tab=b.dataset.tab;render();$('hTabs').querySelector('[aria-selected="true"]').focus()};b.onkeydown=e=>{if(e.key!=='ArrowRight'&&e.key!=='ArrowLeft')return;e.preventDefault();const i=plats.indexOf(tab);tab=plats[(i+(e.key==='ArrowRight'?1:plats.length-1))%plats.length];render();$('hTabs').querySelector('[aria-selected="true"]').focus()}});
  $('hTabs').querySelectorAll('[data-qcopy]').forEach(b=>b.onclick=()=>copy(qs[+b.dataset.qcopy].code,'Consulta copiada'));
  $('hTabs').querySelectorAll('[data-qwrap]').forEach(b=>b.onclick=()=>{const on=b.getAttribute('aria-pressed')!=='true';b.setAttribute('aria-pressed',String(on));$('qc-'+b.dataset.qwrap).classList.toggle('wrap',on)});
  $('hTabs').querySelectorAll('[data-qexp]').forEach(b=>b.onclick=()=>{const on=b.getAttribute('aria-pressed')!=='true';b.setAttribute('aria-pressed',String(on));b.textContent=on?'Recolher':'Expandir';$('qc-'+b.dataset.qexp).classList.toggle('open',on)});};
 const sm=hSummary(h);
 showPanel(h.t,`${pb(h.prio)} <span class="tagx ${sm.cls}">${esc(sm.txt)}</span> <span class="muted">${esc(h.id)}</span>`,
  psec('Hipótese de hunting',`<p>${esc(h.hyp||'—')}</p><p class="muted">Objetivo da investigação: não registrado separadamente na curadoria; a hipótese descreve o que se busca.</p>`)+
  psec('Comportamento esperado',`<p>${esc(h.beh||'—')}</p>`)+
  psec('Técnicas MITRE ATT&CK',`<p>${hTtps(h).map(t=>`<code>${esc(t)}</code>`).join(' ')||'—'}</p><p class="muted">Táticas não registradas na curadoria.</p>`)+
  psec('Telemetria necessária (cenário)',`<p>${esc(h.tel||'—')}</p>`)+(h.ioc_note?psec('Indicadores nas consultas',`<p>${esc(h.ioc_note)}</p>`):'')+
  psec('Consultas por plataforma',`<div id="hTabs"></div><p class="muted">Cada consulta tem estado próprio. A validação de uma consulta não se estende às demais nem a outra plataforma, versão ou ambiente. Nenhuma consulta é executada pela plataforma.</p>${h.legacy?`<p class="muted">Formato legado da curadoria: todas as consultas são tratadas como experimentais${h.legacy_scenario_tested?'; o indicador legado do cenário não comprova validação individual':''}.</p>`:''}`)+
  psec('Critérios de validação e falsos positivos',`<p>${esc(h.val||'—')}</p>`)+
  psec('Recomendações defensivas',`<p>${esc(h.mit||'—')}</p>`)+
  psec('Referências e revisão',`<p class="muted">Curadoria manual (docs/curated.json), atualizada em ${fdt(C.updated)}. Referências não registradas por cenário. Revisões individuais por consulta exibidas em cada consulta.</p>`),origin);
 render();
}
function mHunt(){
 const all=hAll();if(!all.length){$('m-hunt').innerHTML=modHead('Threat Hunting Center','Biblioteca de investigações defensivas.',ic('hunt',28))+'<p class="empty">Curadoria de hunting indisponível.</p>';return}
 const list=hFiltered();const plats=[...new Set(all.flatMap(hPlats))].sort(hPlatCmp);const ttps=countBy(all,hTtps).map(t=>t[0]).sort();
 const qs=all.flatMap(h=>h.queries),stc={};qs.forEach(q=>{const s=qState(q).st;stc[s]=(stc[s]||0)+1});
 const nv=(stc.validada_laboratorio||0)+(stc.validada_ambiente_autorizado||0),nexp=stc.experimental||0,other=qs.length-nv-nexp;
 const valOpts=HQ_ORDER.map(k=>HQ_LBL[k]);
 $('m-hunt').innerHTML=modHead('Threat Hunting Center','Biblioteca de investigações defensivas para SOC e Blue Team. Cada consulta tem validação própria; sem evidência formal, permanece experimental.',ic('hunt',28))+
 `<div class="kpis">${kpiS('k-kev','hunt','Cenários',all.length,'curadoria manual')}${kpiS('k-adv','doc','Consultas',qs.length,'uma por plataforma')}${kpiS('k-crit','grid','Plataformas',plats.length,esc(plats.slice(0,4).join(', '))+(plats.length>4?'…':''))}${kpiS('k-p1','warn','Experimentais',nexp,'sem evidência de validação'+(other?` · ${other} em revisão, pendentes ou descontinuadas`:''))}${kpiS('k-ok','check','Validadas',nv,'por consulta, com evidência registrada')}</div>
 ${ftTgl()}<div class="ftools ftc${MS.ftOpen?' open':''}" id="ftc">${ssel('hPlat','Plataforma',plats,MS.hPlat)}${ssel('hTtp','Técnica',ttps,MS.hTtp)}${ssel('hVal','Validação',valOpts,MS.hVal)}<span class="pane-sub">Plataforma e validação filtram por consulta. Prioridade: filtro no topo.</span></div>
 <p class="vcount"><b>${list.length}</b> de ${all.length} cenários</p>
 <div class="hlist">${list.map(h=>{const sm=hSummary(h);return `<article class="hcard row" tabindex="0" data-k="${esc(h.id)}"><div class="hc-l">${pb(h.prio)}</div><div class="hc-b"><h3>${esc(h.t)}</h3><p class="hc-hyp">${esc(h.hyp)}</p><div class="hc-tags">${hTtps(h).slice(0,4).map(t=>`<code>${esc(t)}</code>`).join('')}${hPlats(h).map(p=>`<span class="tagx tag-en">${esc(p)}</span>`).join('')}</div></div><div class="hc-r"><span class="tagx ${sm.cls}" data-hsum="${sm.ok}/${sm.n}">${esc(sm.txt)}</span><span class="muted">${sm.n} consulta${sm.n===1?'':'s'}</span>${ic('chev',20)}</div></article>`}).join('')||'<p class="empty">Nenhum cenário para os filtros.</p>'}</div>`;
 [['hPlat','hPlat'],['hTtp','hTtp'],['hVal','hVal']].forEach(([id,k])=>$(id).onchange=e=>{MS[k]=e.target.value;saveMS();mHunt();bindFt();$(id).focus()});
 $('m-hunt').querySelectorAll('.hcard').forEach(c=>{const h=all.find(x=>x.id===c.dataset.k);const go=()=>openHunt(h,c);c.onclick=go;c.onkeydown=e=>{if(e.target===c&&(e.key==='Enter'||e.key===' ')){e.preventDefault();go()}}});
}

// ---------------- Status das fontes ----------------
const SRC_CAT=n=>['CISA KEV','NIST NVD','FIRST EPSS'].includes(n)?'Vulnerabilidades':/aviso oficial|nacional/i.test(((D.sources[n]||{}).category||''))?'Avisos oficiais':IOC_SRCS().includes(n)?'Indicadores (IOCs)':/ransomware/i.test(((D.sources[n]||{}).category||''))?'Ransomware':'Notícias e pesquisa';
const SRC_INT=(n,s)=>{const u=String(s.url||'');return /\.json(\?|$)/i.test(u)?'Arquivo JSON':/api\.|\/api\/|rest\//i.test(u)?'API':/rss|feed|\.xml|atom/i.test(u)?'Feed RSS/XML':IOC_SRCS().includes(n)?'API':'Página web'};
const SRC_COV=n=>{const c=D.config||{};return n==='CISA KEV'?`entradas dos últimos ${c.kev_days||30} dias (catálogo completo lido)`:n==='NIST NVD'?`${nvdCov(false)} + enriquecimento dos registros do KEV`:n==='FIRST EPSS'?'pontuação do dia para os CVEs coletados':n==='CISA Advisories'?`avisos dos últimos ${c.news_days||7} dias`:'—'};
const SRC_STATE_TXT={LIVE:'Consultada com sucesso',EMPTY:'Consultada, sem registros',DEGRADED:'Qualidade parcial',STALE:'Desatualizada',UNAVAILABLE:'Indisponível',SUSPENDED:'Fora de operação'};
const authTxt=(n,s)=>s.auth_label||({full:'autorizada (completa)',links_only:'autorizada (só título e link)',aggregate:'autorizada (só agregados)',suspended:'fora de operação'}[modes()[n]||s.mode]||'não informada');
function srcRows(){return Object.entries(D.sources).map(([n,s])=>{const [t,c,e]=stOf(n);const fail=e==='UNAVAILABLE'&&s.error;const notRun=e==='UNAVAILABLE'&&!s.error;
 const kind=e==='SUSPENDED'?'Fora de operação':fail?'Falha na coleta':notRun?(/aguardando/i.test(s.reason||'')?'Coleta ainda não ocorreu':'Sem dados disponíveis'):e==='EMPTY'?'Resposta válida, sem registros elegíveis (não é ausência de ameaças)':e==='DEGRADED'?'Resposta válida com qualidade parcial':e==='STALE'?'Desatualizada (última coleta válida antiga)':'Consultada com sucesso';
 const grp=e==='SUSPENDED'?3:e==='UNAVAILABLE'?0:e==='STALE'?1:e==='DEGRADED'?1.5:2;
 return {n,s,t,c,e,kind,grp,cat:SRC_CAT(n),int:SRC_INT(n,s),cov:SRC_COV(n),why:e==='SUSPENDED'?(s.reason||'Fora de operação.'):redact(s.error||s.reason||'')}}).filter(r=>!MS.srcCat||r.cat===MS.srcCat).sort((a,b)=>a.grp-b.grp||a.n.localeCompare(b.n))}
function mSources(){
 const rows=srcRows(),allR=Object.keys(D.sources).length;const by=e=>rows.filter(r=>r.e===e).length;const enabled=rows.filter(r=>r.e!=='SUSPENDED').length;
 const trig=trigTxt(D.run)||'não registrado';
 const cats=[...new Set(Object.keys(D.sources).map(SRC_CAT))].sort();
 const stDist=[['Em dia / sem registros',by('LIVE')+by('EMPTY')],['Desatualizadas',by('STALE')],['Indisponíveis',by('UNAVAILABLE')],['Suspensas',by('SUSPENDED')]].concat(by('DEGRADED')?[['Qualidade parcial',by('DEGRADED')]]:[]);
 const counts=rows.filter(r=>r.s.fetched_at&&r.e!=='SUSPENDED').map(r=>[r.n,r.s.count??0]);
 const groups=[[0,'Falhas e indisponibilidades'],[1,'Desatualizadas'],[1.5,'Qualidade parcial'],[2,'Em dia'],[3,'Fora de operação']];
 const tm=timesOf();
 const trow=r=>`<tr class="row" tabindex="0" data-k="src-${esc(r.n)}"><td><b>${esc(r.n)}</b><span class="m-only3 muted">${esc(r.cat)}</span></td><td>${esc(r.cat)}</td><td>${esc(r.int)}</td><td><span class="st ${r.c}">${esc(((D.sources[r.n]||{}).origin&&r.e==='LIVE')?'Resposta gravada ('+plainDate((D.sources[r.n].origin||{}).capturado_em)+')':SRC_STATE_TXT[r.e]||r.t)}</span><span class="st-kind">${esc(r.kind)}</span><span class="st-kind st-auth">Autorização: ${esc(authTxt(r.n,r.s))}</span></td><td class="num">${r.s.fetched_at||r.e==='EMPTY'?esc(r.s.count??0):'—'}</td><td class="c-date">${r.s.fetched_at?fdt(r.s.fetched_at):'—'}${r.s.last_attempt&&r.s.last_attempt!==r.s.fetched_at?`<span class="st-kind">tentativa: ${fdt(r.s.last_attempt)}</span>`:''}</td><td>${esc(ageTxt(r.s.fetched_at))}</td><td>${esc(r.cov)}</td><td class="c-why">${esc(r.why||'—')}</td><td>${safeUrl(r.s.url)?`<a class="refl" href="${esc(safeUrl(r.s.url))}" target="_blank" rel="noopener noreferrer" aria-label="Referência oficial de ${esc(r.n)} (nova aba)">${ic('ext',16)}</a>`:'—'}</td></tr>`;
 $('m-sources').innerHTML=modHead('Status das fontes',HIDDEN()?'Saúde operacional, método e créditos das fontes ativas.':'Saúde operacional das fontes de inteligência. Fonte fora de operação não é falha.',ic('sources',28))+
 `<div class="src-times"><span><small>Dados gerados em</small><b>${esc(plainDate(D.generated_at))}</b></span><span><small>Idade da geração</small><b>${esc(ageTxt(D.generated_at))}</b></span>${(ST&&ST.vuln_freshness&&ST.vuln_freshness.last_new_collection)?`<span><small>Última coleta de vulnerabilidades (KEV/NVD)</small><b>${esc(ageTxt(ST.vuln_freshness.last_new_collection))}</b></span>`:''}<span><small>Origem do disparo</small><b>${esc(trig)}</b></span><span><small>Última tentativa de coleta</small><b>${tm.attempt?esc(plainDate(tm.attempt)):'não registrada'}</b></span><span><small>Última coleta válida</small><b>${tm.valid?esc(plainDate(tm.valid)):'por fonte, na tabela'}</b></span><span><small>Geração</small><b>${tm.gen?esc(tm.gen):'não registrada'}</b></span><span><small>Última publicação verificada</small><b>${tm.pub?esc(plainDate(tm.pub.verified_at))+(tm.pub.generation_id!==tm.gen?' (geração anterior)':''):'não verificada'}</b></span></div>
 <div class="kpis kpis-6">${kpiS('k-sub','sources','Fontes cadastradas',allR,'no arquivo de dados')}${kpiS('k-kev','check','Habilitadas',enabled,'publicação não suspensa')}${kpiS('k-ok','okc','Em dia',by('LIVE')+by('EMPTY'),'inclui consultadas sem registros')}${kpiS('k-crit','clock','Desatualizadas',by('STALE'),'última coleta > 45 min')}${kpiS('k-p1','xc','Indisponíveis',by('UNAVAILABLE'),'falha ou coleta não ocorrida')}${HIDDEN()?'':kpiS('k-susp','xc','Fora de operação',by('SUSPENDED'),'não é falha')}${by('DEGRADED')?kpiS('k-deg','warn','Qualidade parcial',by('DEGRADED'),'resposta válida, dados incompletos'):''}</div>
 <div class="work"><section class="pane span4">${secH('Distribuição por estado')}<div class="stack-bar" role="img" aria-label="${esc(stDist.map(([k,n])=>k+': '+n).join('; '))}">${stDist.map(([k,n],i)=>n?`<i class="sb sb${i}" data-wp="${(n/allR*100).toFixed(2)}" title="${esc(k)}: ${n}"></i>`:'').join('')}</div><ul class="sb-leg">${stDist.map(([k,n],i)=>`<li><i class="sb${i}" aria-hidden="true"></i>${esc(k)}<b class="num">${n}</b></li>`).join('')}</ul><p class="pane-sub">${tm.gen?'Qualidade parcial (DEGRADED) é avaliada a cada coleta.':'Este arquivo de dados é anterior ao pipeline da Entrega 2: qualidade parcial (DEGRADED) não registrada.'}</p></section>
 <section class="pane span4">${secH('Registros por fonte','só fontes com coleta válida')}${hbarsS(counts,{empty:'Nenhuma fonte com coleta válida.'})}</section>
 <section class="pane span4">${secH('Por categoria de inteligência')}${hbarsS(countBy(Object.keys(D.sources),SRC_CAT))}</section></div>
 ${ftTgl()}<div class="ftools ftc${MS.ftOpen?' open':''}" id="ftc">${ssel('sCat','Categoria',cats,MS.srcCat)}<span class="pane-sub">Sem histórico de disponibilidade, SLA, latência ou percentual de sucesso: o coletor não registra esses dados.</span></div>
 ${groups.map(([g,t])=>{const rs=rows.filter(r=>r.grp===g);return rs.length?`<h3 class="sec-t">${esc(t)} <span class="muted">${rs.length}</span></h3><div class="tbl-wrap src-wrap"><table class="vt st-t" ${g===3?'':''}><thead><tr><th scope="col">Fonte</th><th scope="col">Categoria</th><th scope="col">Integração</th><th scope="col">Estado</th><th scope="col">Registros</th><th scope="col">Última coleta válida</th><th scope="col">Idade</th><th scope="col">Cobertura temporal</th><th scope="col">Motivo</th><th scope="col"><span class="sr-only">Referência</span></th></tr></thead><tbody>${rs.map(trow).join('')}</tbody></table></div>`:''}).join('')}`;
 const esc_=D.sources['GitHub Advisory Database']&&D.sources['GitHub Advisory Database'].escopo;
 if(esc_)$('m-sources').insertAdjacentHTML('beforeend',`<section class="pane">${secH('GitHub Advisory Database — escopo','enriquecimento das CVEs já monitoradas; não é cobertura completa do GHSA')}${dl2({'Recebidos':esc(String(esc_.recebidos??'—')),'Válidos':esc(String(esc_.validos??'—')),'CVEs correlacionadas':esc(String(esc_.cves_correlacionadas??0)),'Produtos enriquecidos':esc(String(esc_.produtos_enriquecidos??0)),'Versões corrigidas identificadas':esc(String(esc_.versoes_corrigidas??0)),'Sem correspondência no painel':esc(String(esc_.sem_correspondencia??0)),'Exclusivos não incorporados':esc(String(esc_.exclusivos_nao_incorporados??0))})}<p class="muted small">${esc(esc_.nota||'')}</p></section>`);
 if(HIDDEN())$('m-sources').insertAdjacentHTML('beforeend',`<section class="pane method">${secH('Créditos e licenças')}<ul class="checks credits">${CREDITS.filter(c=>D.sources[c[0]]||(c[0]==='MITRE ATT&CK'&&ATK)).map(([n,t,u])=>`<li><b>${esc(n)}</b> — ${esc(t)} ${u?aExt(u,'termos'):''}</li>`).join('')}</ul><p class="muted small">Cada registro publicado guarda a fonte de cada campo (proveniência). Pedidos de correção ou remoção: contato@intelsecops.com.</p></section>`);
 window.__srcRows=rows;
 $('sCat').onchange=e=>{MS.srcCat=e.target.value;saveMS();mSources();bindFt();applyBars();renderExport();$('sCat').focus()};
}
const CREDITS=[['CISA KEV','catálogo de vulnerabilidades exploradas, CISA (CC0 1.0).','https://www.cisa.gov/known-exploited-vulnerabilities-catalog'],['NIST NVD','“This product uses data from the NVD API but is not endorsed or certified by the NVD.”','https://nvd.nist.gov/developers/terms-of-use'],['FIRST EPSS','Exploit Prediction Scoring System, FIRST.org.','https://www.first.org/epss/'],['CVE Program','CVE® — Copyright © The MITRE Corporation; CVE Terms of Use.','https://www.cve.org/Legal/TermsOfUse'],['CISA Advisories','avisos da CISA (título e link).','https://www.cisa.gov/news-events/cybersecurity-advisories'],['CERT-EU','© CERT-EU, reutilização sob CC BY 4.0 (título e link).','https://cert.europa.eu/legal-notice'],['GitHub Advisory Database','github/advisory-database, CC BY 4.0.','https://github.com/github/advisory-database'],['MITRE ATT&CK','© The MITRE Corporation. Reproduzido e distribuído com permissão da MITRE.','https://attack.mitre.org/resources/legal-and-branding/terms-of-use/']];
const ftTgl=()=>`<button type="button" class="btn btn-sm ft-tgl" id="ftTgl" aria-expanded="${!!MS.ftOpen}" aria-controls="ftc">${ic('filter',18)}Filtros do módulo${ic('chevd',16)}</button>`;
const MODS={brief:mBrief,ransom:mRansom,actors:mActors,iocs:mIocs,brasil:mBrasil,watch:mWatch,hunt:mHunt,sources:mSources};
function renderModules(){const f=MODS[cur];if(!f)return;f();bindFt()}
function bindFt(){const t=$('ftTgl');if(t)t.onclick=()=>{MS.ftOpen=!MS.ftOpen;saveMS();t.setAttribute('aria-expanded',String(MS.ftOpen));$('ftc').classList.toggle('open',MS.ftOpen)}}

const normalize=d=>{d.vulns=d.vulns||[];d.iocs=d.iocs||[];d.news=d.news||[];d.sources=d.sources||{};delete d.ransomware;return d};
// carregamento condicional. O status.json (leve) é revalidado pelo navegador (ETag/Last-Modified,
// cache 'no-cache'); o data.json só é baixado quando a geração muda, num endereço por geração (?g=), o que
// evita servir dado velho de CDN. Falha de rede ou arquivo inválido preserva a última versão válida.
let ST=null,lastCheck=0,loadErr=null,badGen=null;
// formato antigo (sem schema_version) continua aceito; se presente, precisa ser inteiro
const validData=d=>!!d&&typeof d==='object'&&!Array.isArray(d)&&(d.schema_version===undefined||Number.isInteger(d.schema_version))&&(!d.sources||typeof d.sources==='object')&&Array.isArray(d.vulns||[]);
const timesOf=()=>{const ss=Object.values((D&&D.sources)||{}).filter(s=>s.status!=='SUSPENDED');const mx=k=>ss.map(s=>s[k]).filter(Boolean).sort().pop()||null;
 return {attempt:(ST&&ST.last_attempt)||mx('last_attempt'),valid:(ST&&ST.last_valid_collection)||mx('last_success'),gen:(ST&&ST.generation_id)||(D&&D.run&&D.run.generation_id)||null,pub:ST&&ST.last_verified_publication}};
async function getStatus(){
 const r=await fetch('status.json',{cache:'no-cache'});
 if(r.status===404)return null;                       // pacote anterior à Entrega 2: segue só com data.json
 if(!r.ok)throw new Error('status.json HTTP '+r.status);
 const st=await r.json();if(!st||typeof st.generation_id!=='string')throw new Error('status.json inválido');return st}
async function load(manual){
 lastCheck=Date.now();
 try{
  let st=null,stErr=null;try{st=await getStatus()}catch(e){stErr=e}
  const gen=st&&st.generation_id,curGen=D&&((D.run&&D.run.generation_id)||(ST&&ST.generation_id));
  let changed=false;
  if(!D||!st||gen!==curGen){
   const url=gen?'data.json?g='+encodeURIComponent(gen):'data.json?t='+Date.now();
   // depois de uma tentativa falha para a mesma geração, ignora o cache do navegador (cache:'reload')
   const d=await fetch(url,{cache:!gen?'no-store':badGen===gen?'reload':'default'}).then(r=>{if(!r.ok)throw new Error('HTTP '+r.status);return r.json()});
   if(!validData(d)){badGen=gen;throw new Error('data.json com estrutura inválida')}
   const dGen=d.run&&d.run.generation_id;
   if(gen&&dGen&&dGen!==gen&&D){badGen=gen;throw new Error('geração do data.json ('+dGen+') diverge do status.json ('+gen+'); possível atraso de CDN')}
   badGen=null;
   changed=!D||D.generated_at!==d.generated_at;D=normalize(d);
  }
  if(st)ST=st;
  if(!C)C=await fetch('curated.json?t='+Date.now()).then(r=>r.ok?r.json():null).catch(()=>null);
  if(ATK===null)ATK=!(D.catalogs&&D.catalogs.attack==='attack.json')?false:await fetch('attack.json?t='+Date.now()).then(r=>r.ok?r.json():false).catch(()=>false);
  if(!L6&&D.presentation&&D.presentation.layout==='6'){L6=true;renderNav();document.querySelectorAll('#side .nlink').forEach(a=>{const on=a.dataset.v===cur;a.classList.toggle('on',on);on?a.setAttribute('aria-current','page'):a.removeAttribute('aria-current')});if(cur)$('vt').textContent=TITLES[cur]}
  navScope();originBanner();
  loadErr=null;
  renderFilters();render();
  if(manual)toast(changed?`Novo arquivo carregado: gerado em ${fdt(D.generated_at)}.`:`O arquivo disponível é o mesmo, gerado em ${fdt(D.generated_at)}. Novas coletas dependem do agendamento do servidor.`);
 }catch(e){
  loadErr=e;
  if(D){renderMeta();const m=$('meta');if(m)m.insertAdjacentHTML('beforeend',`<span class="m-warn"> <span class="dot" aria-hidden="true">•</span>atualização falhou; exibindo a última versão válida</span>`);if(manual)toast('Não foi possível atualizar: '+e.message+'. A última versão válida continua exibida.')}
  else{$('meta').textContent='Falha ao carregar data.json: '+e.message;$('coverage').className='coverage down';$('coverage').innerHTML='<div class="cov-row"><span class="cov-main">Indisponível: não foi possível ler data.json.</span></div>'}
 }
}
window.__iso_load={state:()=>({gen:D&&((D.run&&D.run.generation_id)||null),status:ST&&ST.generation_id,err:loadErr&&loadErr.message}),load};
$('refresh').onclick=()=>load(true);
setInterval(()=>{if(!document.hidden)load(false)},POLL_MS);       // aba inativa: nenhuma consulta
document.addEventListener('visibilitychange',()=>{if(!document.hidden&&Date.now()-lastCheck>POLL_MS)load(false)});
setInterval(()=>{if(D){renderMeta()}},60000);
window.__iso={csvStr,safeUrl,defang,state:()=>({p:F.p,t:F.t,v:F.v,prios:[...F.prios],base:VF.base,sev:VF.sev,cvss9:VF.sev==='crit',lsev:LF.sev,cur}),kpi:k=>k==='adv'?advRows().length:KPI[k].rows().length,vulnRows:()=>sortedVulns().map(v=>v.cve),latest:()=>latestRows().map(v=>v.cve),latestBy:r=>latestRows(r).map(v=>v.cve),brief:()=>{const b=briefData();return {kev:b.kv.length,p1:b.p1.length,crit:b.crit.length,high:b.high.length,kev2d:b.kev2d,crit2d:b.crit2d,high2d:b.high2d}},vcsv:()=>vCsv(sortedVulns())};
show();load(false);
}
