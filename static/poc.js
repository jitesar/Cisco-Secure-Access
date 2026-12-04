'use strict';

Object.assign(MESSAGES.cs,{
  pocHits:'Počet hitů podle ACL pravidla',pocHitBasis:'Jeden hit odpovídá jednomu záznamu v daném zdroji.',pocNoRule:'Bez Rule ID',
  pocIncludeHits:'Zahrnout počty hitů ACL pravidel (prodlouží výpočet)',pocTrafficOnly:'{index}/{total} · {subject} · {ip} · {source} — počítám objem přenosů.',
  pocPeriod:'Období reportu',pocCustom:'Vlastní interval',pocSetup:'Nastavit subjekty',pocNamed:'Pojmenované subjekty pro report a synchronizaci (jeden řádek: název = IP adresy nebo rozsahy)',
  pocSync:'Synchronizovat ze S3',pocZip:'Stáhnout ZIP',pocAll:'Dokončená synchronizace zahrnuje detaily všech zdrojů.',
  pocWatched:'Ve starší části intervalu jsou detaily uchovány pro sledované zdroje.',
  pocPending:'Pro tento interval chybí dokončená synchronizace detailů se současným nastavením.',
  pocNoSubjects:'Nejprve pojmenujte subjekty a přiřaďte jim zdrojové adresy v nastavení.',
  pocImpact:'Synchronizace zkontroluje S3 a stáhne nové, změněné nebo potřebné starší logy. Lokální databáze může narůst. Úplná historie zůstane {full} h, sledovaná historie bude {extended} h. Data mimo retenci se při synchronizaci odstraní.',
  pocOld:'Interval již nelze celý doplnit z posledních 30 dnů.',pocBusy:'Probíhá synchronizace. Po dokončení se pokrytí znovu ověří.',
  pocBuilding:'Ověřuji pokrytí zvoleného období…',pocAddresses:'Vyhledávám zdrojové IP adresy v lokálních záznamech…',pocTraffic:'{index}/{total} · {subject} · {ip} · {source} — počítám objem přenosů a hity ACL.',pocExcel:'Vytvářím souhrnný Excel…',pocPdfStage:'Vytvářím PDF {index}/{total} · {subject}…',pocPack:'Balím Excel a PDF do ZIPu…',pocSaving:'Ukládám {name}…',pocDone:'Soubor {name} byl uložen.',pocSelectSubjects:'Subjekty zahrnuté do ZIPu',pocDownloaded:'Staženo do složky Downloads · {name}',pocSaveError:'ZIP se nepodařilo uložit do složky Downloads.',pocChanged:'Data nebo nastavení se změnila. Ověřte znovu období.',
  invalidSubjects:'Každý subjekt musí mít jedinečný název a platný neprázdný IP filtr.',pocOverlap:'Subjekty obsahují společnou zdrojovou IP. Upravte jejich rozsahy.',
  pocDecisive:'Rozhodující objem',pocActive:'Aktivní IP',pocBasis:'Rozhodující objem = vyšší z měření firewallu a proxy za subjekt.',pocSubjects:'Subjekty',pocDay:'Denní objem',pocAsOf:'K poslední synchronizaci',pocUnknown:'Platí pro dostupné zdrojové logy. Nula znamená žádné zaznamenané bajty.'
});
Object.assign(MESSAGES.en,{
  pocHits:'Hits by ACL rule',pocHitBasis:'One hit is one log record from the indicated source.',pocNoRule:'No Rule ID',
  pocIncludeHits:'Include ACL rule hit counts (takes longer)',pocTrafficOnly:'{index}/{total} · {subject} · {ip} · {source} — calculating traffic volume.',
  pocPeriod:'Report period',pocCustom:'Custom interval',pocSetup:'Configure subjects',pocNamed:'Named subjects for reporting and synchronization (one line: name = source IPs or ranges)',
  pocSync:'Synchronize from S3',pocZip:'Download ZIP',pocAll:'Completed synchronization covers details for all sources.',
  pocWatched:'Older details are retained for watched sources.',
  pocPending:'Detail synchronization for this interval and the current settings is incomplete.',pocNoSubjects:'First name the subjects and assign their source addresses in settings.',
  pocImpact:'Sync checks S3 and downloads new, changed or required historical logs. The local database may grow. Full history stays at {full} h and watched history will be {extended} h. Sync removes data outside retention.',
  pocOld:'This interval can no longer be fully backfilled within the last 30 days.',pocBusy:'Synchronization in progress. Coverage will be checked again when it finishes.',
  pocBuilding:'Checking coverage for the selected period…',pocAddresses:'Finding source IP addresses in local records…',pocTraffic:'{index}/{total} · {subject} · {ip} · {source} — calculating traffic volume and ACL hits.',pocExcel:'Building the Excel summary…',pocPdfStage:'Building PDF {index}/{total} · {subject}…',pocPack:'Packaging Excel and PDFs into the ZIP…',pocSaving:'Saving {name}…',pocDone:'Saved {name}.',pocSelectSubjects:'Subjects to include in ZIP',pocDownloaded:'Downloaded to Downloads · {name}',pocSaveError:'Could not save the ZIP to Downloads.',pocChanged:'Data or settings changed. Check the period again.',
  invalidSubjects:'Each subject needs a unique name and a valid non-empty source IP filter.',pocOverlap:'Subjects share a source IP. Adjust their ranges.',
  pocDecisive:'Deciding volume',pocActive:'Active IPs',pocBasis:'Deciding volume = the larger of the firewall and proxy measurements per subject.',pocSubjects:'Subjects',pocDay:'Daily volume',pocAsOf:'As of last synchronization',pocUnknown:'Based on available source logs. Zero means no recorded bytes.'
});

const pocTokens=value=>value.trim().replace(/\s*([-–—])\s*/g,'$1').split(/[,;\s]+/).filter(Boolean);
const pocSources=['firewall','proxy'];
function pocTotals(report,source){
  return Object.values(report.addresses).reduce((sum,row)=>sum.map((n,i)=>n+(row[source]?.[i]||0)),[0,0,0,0]);
}
function pocVolume(values){return values?values[1]+values[2]:0}
function pocWorkbook(data,period){
  const volumeKeys=['received','sent','totalColumn'];
  const headers=unit=>pocSources.flatMap(source=>
    volumeKeys.map(key=>t(source)+'\n'+t(key)+' ('+unit+')'));
  function volumes(bySource,divisor){
    return pocSources.flatMap(source=>{
      const [,rx,tx]=bySource[source]||[0,0,0];
      return [rx/divisor,tx/divisor,(rx+tx)/divisor];
    });
  }
  const rows=[['PoC Report',period],[t('pocBasis')],[t('pocUnknown')],[],
    [t('pocSubjects'),t('pocActive'),...headers('GB'),t('pocDecisive')+' (GB)']];
  const styles=new Map([[rows[0],'title'],[rows[4],'header']]);
  const summaryRoles=[null,null,...volumeKeys,'proxyReceived','sent','totalColumn'];
  const tableRoles=new Map([[rows[4],summaryRoles]]);
  const sums=Array(8).fill(0);
  for(const r of data.reports){
    const active=Object.values(r.addresses).filter(v=>Object.keys(v).length).length;
    const totals=Object.fromEntries(pocSources.map(source=>[source,pocTotals(r,source)]));
    const metrics=[active,...volumes(totals,1e9),Math.max(pocVolume(totals.firewall),pocVolume(totals.proxy))/1e9];
    metrics.forEach((v,i)=>sums[i]+=v);
    rows.push([r.name,...metrics]);
  }
  rows.push([t('total'),...sums]);
  styles.set(rows.at(-1),'total');
  for(const r of data.reports){
    rows.push([],[r.name,r.ips],[t('sourceIP'),t('firewall')+'\n'+t('reportRecords'),...headers('B'),t('proxy')+'\n'+t('reportRecords')]);
    styles.set(rows.at(-2),'section');
    styles.set(rows.at(-1),'header');
    tableRoles.set(rows.at(-1),summaryRoles);
    for(const [ip,v] of Object.entries(r.addresses))rows.push([ip,v.firewall?.[0]||0,...volumes(v,1),v.proxy?.[0]||0]);
  }
  return reportXLS(rows,styles,[34,30,20,20,20,20,20,20,25],tableRoles);

}
function pocPDF(r,data,period){
  const w=1000,h=1414,pages=[],canvas=document.createElement('canvas');
  canvas.width=w;canvas.height=h;
  const ctx=canvas.getContext('2d');
  function text(str,x,y,size=19,color='#21394b',bold=false,width=900){
    ctx.fillStyle=color;ctx.font=(bold?'bold ':'')+size+'px sans-serif';ctx.fillText(String(str),x,y,width);
  }
  function rect(x,y,width,height,color){ctx.fillStyle=color;ctx.fillRect(x,y,width,height)}
  function header(){
    rect(0,0,w,h,'white');rect(0,0,w,168,'#112d40');
    text('CISCO SECURE ACCESS   /   PoC Report',48,48,20,'#88ded0',true);
    text(r.name,48,101,39,'#ffffff',true);text(period,48,143,20,'#e1eff5');
  }
  function finish(){text('CSA Traffic   /   '+r.name,48,h-35,16);text(pages.length+1,w-75,h-35,16);pages.push(canvas.toDataURL('image/jpeg',.9))}
  header();
  const dayFormat=new Intl.DateTimeFormat('sv-SE',{timeZone,year:'numeric',month:'2-digit',day:'2-digit'});
  const dates=new Map();
  for(let ms=Date.parse(data.start);ms<Date.parse(data.end);ms+=3600000)dates.set(dayFormat.format(ms),[[0,0],[0,0]]);
  dates.set(dayFormat.format(Date.parse(data.end)-1),[[0,0],[0,0]]);
  for(const [hour,row] of Object.entries(r.series)){
    const day=dayFormat.format(Math.max(Date.parse(data.start),Number(hour)*1000));
    const totals=dates.get(day)||[[0,0],[0,0]];
    pocSources.forEach((s,i)=>{if(row[s]){totals[i][0]+=row[s][0];totals[i][1]+=row[s][1]}});
    dates.set(day,totals);
  }
  const days=[...dates.keys()].sort(),colors=['#067d78','#6653a5'];
  pocSources.forEach((s,i)=>{
    const x=48+460*i,[count,rx,tx,missing]=pocTotals(r,s),y=440+i*155;
    rect(x,190,444,153,'#eef4f6');rect(x,190,5,153,colors[i]);
    text(t(s),x+18,222,22,colors[i],true);text(t('totalColumn')+' · '+bytes(rx+tx),x+18,266,30,'#163646',true,410);
    text(t('received')+' '+bytes(rx)+'   /   '+t('sent')+' '+bytes(tx),x+18,295,18,'#345064',false,410);
    text(t('reportRecords')+' '+fmt.format(count)+'  ·  '+t('reportMissing')+' '+fmt.format(missing),x+18,325,15,'#345064',false,410);
    const max=Math.max(0,...days.map(d=>dates.get(d)[i][0]+dates.get(d)[i][1]));
    text(t(s)+'   ·   '+bytes(max)+' max.',48,y-10,18,colors[i],true);
    rect(48,y+65,904,1,'#a9b9c5');
    days.forEach((day,j)=>{
      if(!max)return;
      const [rx,tx]=dates.get(day)[i],x=48+j*904/days.length,width=904/days.length*.76;
      const rxHeight=60*rx/max,txHeight=60*tx/max;
      rect(x,y+65-rxHeight,width,rxHeight,colors[0]);
      rect(x,y+65-rxHeight-txHeight,width,txHeight,colors[1]);
    });
    const dayLabel=day=>new Intl.DateTimeFormat(language==='cs'?'cs-CZ':'en-GB',{timeZone:'UTC',day:'numeric',month:'short'}).format(new Date(day+'T12:00Z'));
    text(dayLabel(days[0]),48,y+88,15);text(dayLabel(days.at(-1)),846,y+88,15);
  });
  text(t('pocDay'),48,392,25,'#163646',true);
  rect(510,377,14,14,colors[0]);text(t('received'),532,390,17);
  rect(710,377,14,14,colors[1]);text(t('sent'),732,390,17);
  let y=744,tableSource='';
  function line(label,values=[],bold=false){
    if(y>h-92){finish();header();y=218;if(values.length&&!bold)tableHeader()}
    text(label,48,y,18,'#21394b',bold,values.length?250:900);
    values.forEach((v,i)=>text(v,310+163*i,y,17,'#21394b',bold,154));y+=30;
  }
  function tableHeader(){
    if(y>h-145){finish();header();y=218}
    line(t(tableSource),[],true);
    line(t('sourceIP'),[t('received'),t('sent'),t('totalColumn'),t('reportRecords')],true);
  }
  function hitsHeader(){
    text(t('pocHits'),48,y,25,'#163646',true);y+=28;
    text(t('pocHitBasis'),48,y,16);y+=34;
    rect(48,y-23,904,32,'#e3eff2');
    text(t('aclRuleName'),58,y,17,'#163646',true);
    text(t('firewall'),683,y,17,'#163646',true);
    text(t('proxy'),833,y,17,'#163646',true);
    y+=39;
  }
  if(r.ruleHits){
    hitsHeader();
    if(!r.ruleHits.length)line(t('emptyTable'));
    for(const hit of r.ruleHits){
      if(y>h-92){finish();header();y=218;hitsHeader()}
      const label=hit.name?hit.name+' · '+hit.id:hit.id?'Rule ID '+hit.id:t('pocNoRule');
      text(label,58,y,17,'#21394b',false,605);
      text(fmt.format(hit.firewall),683,y,18);
      text(fmt.format(hit.proxy),833,y,18);
      y+=30;
    }
    y+=20;
  }
  line(t('csvIP'),[],true);
  const tokens=pocTokens(r.ips);let scope='';
  for(const token of tokens){if(scope&&ctx.measureText(scope+', '+token).width>890){line(scope);scope=''}scope+=(scope?', ':'')+token}
  line(scope);line(t('pocUnknown'));y+=12;
  for(const source of pocSources){
    tableSource=source;tableHeader();
    for(const [ip,v] of Object.entries(r.addresses)){
      const [count,rx,tx]=v[source]||[0,0,0];
      line(ip,[bytes(rx),bytes(tx),bytes(rx+tx),fmt.format(count)]);
    }
    y+=18;
  }
  finish();return reportPDFPages(pages,w,h);
}

// Store already compressed page images without recompressing the archive.
function pocZip(files){
  const parts=[],central=[],enc=new TextEncoder();let position=0;
  const table=Uint32Array.from({length:256},(_,n)=>{for(let k=0;k<8;k++)n=(n>>>1)^((n&1)?0xedb88320:0);return n>>>0});
  function header(size,fields){return exportBytes(size,view=>{for(const [offset,width,value] of fields)view['setUint'+width](offset,value,true)})}
  for(const [name,body] of files){
    const label=enc.encode(name);let crc=0xffffffff;
    for(const b of body)crc=table[(crc^b)&255]^(crc>>>8);
    const common=[[4,16,20],[6,16,2048],[12,16,33],[14,32,~crc],[18,32,body.length],[22,32,body.length],[26,16,label.length]];
    parts.push(header(30,[[0,32,0x04034b50],...common]),label,body);
    central.push(header(46,[[0,32,0x02014b50],[4,16,20],...common.map(([o,w,v])=>[o+2,w,v]),[42,32,position]]),label);
    position+=30+label.length+body.length;
  }
  const directory=exportJoin(central);
  return new Blob([...parts,directory,header(22,[[0,32,0x06054b50],[8,16,files.length],[10,16,files.length],[12,32,directory.length],[16,32,position]])],{type:'application/zip'});
}

function initializePoc(){
  const dialog=$('#poc-dialog'),period=$('#poc-period'),sync=$('#poc-sync'),download=$('#poc-export'),statusNode=$('#poc-status');
  let coverage=null,request=0,busy=false,poll=null,query='';
  const excluded=new Set();
  const selectedNames=()=>coverage?.subjects.filter(s=>!excluded.has(s.name)).map(s=>s.name)||[];
  const refresh=async()=>{
    const seq=++request;
    coverage=null;sync.hidden=true;download.disabled=true;
    $('#poc-custom').hidden=period.value!=='custom';
    $('#poc-impact').textContent='';$('#poc-range').textContent='';$('#poc-coverage').textContent='';$('#poc-subjects').replaceChildren();
    try{
      const params=period.value==='custom'?new URLSearchParams({from:zonedDate($('#poc-from').value).toISOString(),to:zonedDate($('#poc-to').value).toISOString()}):new URLSearchParams({hours:period.value});
      const data=await api('/api/poc/coverage?'+params);
      if(seq!==request||!dialog.open)return;
      coverage=data;query=params.toString();
      $('#poc-range').textContent=displayTimestamp(data.start)+' — '+displayTimestamp(data.end)+' · '+timeZone;
      $('#poc-coverage').textContent=t(!data.subjects.length?'pocNoSubjects':!data.ready?'pocPending':data.full?'pocAll':'pocWatched');
      if(period.value!=='custom'&&data.asOf)$('#poc-range').textContent+=' · '+t('pocAsOf');
      for(const subject of data.subjects){
        const label=document.createElement('label'),input=document.createElement('input');
        input.type='checkbox';input.checked=!excluded.has(subject.name);
        input.onchange=()=>{
          if(input.checked)excluded.delete(subject.name);else excluded.add(subject.name);
          statusNode.textContent='';
          download.disabled=busy||!data.ready||!selectedNames().length;
        };
        const name=document.createElement('strong'),addresses=document.createElement('span');
        name.textContent=subject.name;addresses.textContent=subject.ips;
        label.append(input,name,addresses);
        $('#poc-subjects').append(label);
      }
      download.disabled=!data.ready||busy||!selectedNames().length;
      if(data.subjects.length&&(!data.ready||period.value!=='custom')){
        sync.hidden=!data.extend;sync.disabled=busy;
        $('#poc-impact').textContent=data.extend?t('pocImpact',{full:connection.fullHours??connection.syncDays*24,extended:Math.max(data.extend,data.trackedHours)})+' '+diskUsageText(connection.storage):t('pocOld');
      }
    }catch(e){if(seq===request)$('#poc-coverage').textContent=translateError(e.message)}
  };
  function lock(value){
    busy=value;
    for(const node of [period,$('#poc-from'),$('#poc-to'),$('#poc-include-hits'),$('#poc-selection'),$('#poc-settings'),sync])node.disabled=value;
    download.disabled=value||!coverage?.ready||!selectedNames().length;
  }
  async function watch(){
    try{
      const state=await api('/api/status');
      if(!dialog.open)return;
      if(state.running){statusNode.textContent=t('pocBusy')+' '+(state.processed||0)+' / '+(state.total||0);poll=setTimeout(watch,2000);return}
      lock(false);statusNode.textContent=state.error?translateError(state.error):'';await refresh();
    }catch(e){lock(false);statusNode.textContent=translateError(e.message)}
  }
  $('#poc-open').addEventListener('click',async()=>{
    if(!connection.configured){showSettings();return}
    const keys=['hour1','hours24','days3','days7','weeks2','weeks3','month1','pocCustom'];
    period.replaceChildren(...[1,24,72,168,336,504,720,'custom'].map((h,i)=>new Option(t(keys[i]),h)));period.value='720';
    $('#poc-from').value=$('#from').value;$('#poc-to').value=$('#to').value;
    statusNode.textContent='';dialog.showModal();lock(false);
    await refresh();
    if(dialog.open&&lastStatus?.running){lock(true);void watch()}
  });
  for(const node of [period,$('#poc-from'),$('#poc-to')])node.addEventListener('input',()=>{statusNode.textContent='';void refresh()});
  $('#poc-settings').onclick=()=>{dialog.close();showSettings();$('#watch-subjects').focus()};
  dialog.addEventListener('close',()=>{++request;clearTimeout(poll);$('#poc-progress').hidden=true});
  sync.onclick=async()=>{
    if(!coverage||busy)return;
    const required=coverage.extend;
    lock(true);
    try{
      if(required>coverage.trackedHours){
        const {cacheId,fullHours,trackedIdentities,trackedIPs,subjects}=connection;
        const saved=await api('/api/settings/window',{method:'POST',body:JSON.stringify({cacheId,fullHours,trackedIdentities,trackedIPs,subjects,trackedHours:required})});
        Object.assign(connection,saved);
      }
      await api('/api/poc/sync',{method:'POST'});wasRunning=true;await watch();
    }catch(e){lock(false);statusNode.textContent=translateError(e.message);await refresh()}
  };
  download.onclick=async()=>{
    const names=selectedNames();
    if(!coverage?.ready||busy||!names.length)return;
    const seq=request;
    const includeHits=$('#poc-include-hits').checked;
    const progressId=crypto.randomUUID();
    const box=$('#poc-progress'),bar=box.querySelector('progress'),clock=box.querySelector('span');
    const filename='PoC-Report-'+wallValue(new Date(coverage.end)).slice(0,10)+'.zip';
    const started=performance.now(),subjects=names.length;
    bar.max=2*subjects+2;
    bar.removeAttribute('value');
    let calculating=true,timer;
    function tick(){
      const seconds=Math.floor((performance.now()-started)/1000);
      clock.textContent=Math.floor(seconds/60)+'∶'+String(seconds%60).padStart(2,'0');
    }
    async function readProgress(){
      try{
        const state=await api('/api/report-progress?id='+progressId);
        if(!calculating||seq!==request)return;
        if(state.stage==='addresses')statusNode.textContent=t('pocAddresses');
        if(state.stage==='traffic'){
          bar.value=state.index-1;
          statusNode.textContent=t(includeHits?'pocTraffic':'pocTrafficOnly',{...state,source:t(state.source)});
        }
      }catch{/* The data request reports export failures. */}
      if(calculating&&seq===request)timer=setTimeout(readProgress,500);
    }
    async function showStage(message){
      statusNode.textContent=message;
      await new Promise(resolve=>requestAnimationFrame(()=>setTimeout(resolve,0)));
      return seq===request;
    }
    lock(true);statusNode.textContent=t('pocBuilding');
    let elapsed;
    try{
      const handle=window.showSaveFilePicker?await window.showSaveFilePicker({suggestedName:filename,types:[{description:'ZIP',accept:{'application/zip':['.zip']}}]}):null;
      if(seq!==request)return;
      box.hidden=false;tick();
      elapsed=setInterval(tick,500);
      timer=setTimeout(readProgress,100);
      const data=await api('/api/poc/data?'+query+'&stamp='+encodeURIComponent(coverage.stamp)+'&subjects='+encodeURIComponent(JSON.stringify(names))+'&aclHits='+(includeHits?'1':'0')+'&progressId='+progressId);
      calculating=false;
      if(seq!==request)return;
      if(data.reports.length!==names.length||data.reports.some((r,i)=>r.name!==names[i]))throw Error('pocChanged');
      const label=displayTimestamp(data.start)+' — '+displayTimestamp(data.end)+' · '+timeZone;
      bar.value=subjects;
      if(!await showStage(t('pocExcel')))return;
      const files=[['PoC Report.xls',pocWorkbook(data,label)]];
      for(const [i,r] of data.reports.entries()){
        bar.value=subjects+1+i;
        if(!await showStage(t('pocPdfStage',{index:i+1,total:data.reports.length,subject:r.name})))return;
        const safe=r.name.replace(/[^\p{L}\p{N} _.-]/gu,'_').replace(/[. ]+$/,'');
        files.push([String(i+1).padStart(2,'0')+' - '+safe+'.pdf',pocPDF(r,data,label)]);
      }
      bar.value=bar.max-1;
      if(!await showStage(t('pocPack')))return;
      const zip=pocZip(files);
      if(handle){
        if(!await showStage(t('pocSaving',{name:handle.name})))return;
        const output=await handle.createWritable();
        await output.write(zip);
        await output.close();
        if(seq===request)statusNode.textContent=t('pocDone',{name:handle.name});
      }else{
        if(!await showStage(t('pocSaving',{name:filename})))return;
        const saved=await api('/api/poc/download',{method:'POST',headers:{'Content-Type':'application/zip','X-Report-Name':filename},body:zip});
        if(seq===request)statusNode.textContent=t('pocDownloaded',{name:saved.name});
      }
    }catch(e){
      if(seq===request){
        statusNode.textContent=e.name==='AbortError'?'':translateError(e.message);
        lock(false);box.hidden=true;
        if(e.name!=='AbortError')await refresh();
      }
    }finally{
      calculating=false;clearTimeout(timer);clearInterval(elapsed);
      if(seq===request||!dialog.open)box.hidden=true;
      if(seq===request&&dialog.open)lock(false);
    }
  };
}
