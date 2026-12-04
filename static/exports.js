'use strict';
function retentionNotes(snapshot,translate){
  const window=snapshot.retention;
  if(!window?.fullHours)return [];
  const notes=snapshot.retentionPending?[translate('retentionPending')]:[];
  const asOf=snapshot.retentionAsOf?Date.parse(snapshot.retentionAsOf):Date.now();
  const age=(asOf-Date.parse(snapshot.query.get('from')))/3600000;
  if(age>window.fullHours&&window.trackedHours>window.fullHours){
    notes.push(translate('retentionPartial',{full:window.fullHours,extended:window.trackedHours}));
    notes.push([...window.trackedIdentities,window.trackedIPs].filter(Boolean).join(', '));
  }
  if(age>window.trackedHours)notes.push(translate('retentionOutside',{hours:window.trackedHours}));
  return notes;
}
// Export the rendered snapshot. Never read connection settings or unsaved filters.
function reportDocument(snapshot, translate, generated=new Date()) {
  const q=snapshot.query, totals=snapshot.totals;
  const zone=snapshot.timeZone||timeZone,stamp=value=>displayTimestamp(value,zone);
  const total=totals.received+totals.sent;
  const seconds=(new Date(q.get('to'))-new Date(q.get('from')))/1000;
  const rows=[
    ['CSA Traffic',translate('reportTitle')],
    [translate('timeZoneLabel'),zone],
    [translate('reportGenerated'),stamp(generated)],
    [translate('csvSource'),translate(q.get('source')==='proxy'?'proxy':'firewall')],
    [translate('csvIP'),q.get('subnet')||translate('allSources')],
    [translate('csvIdentity'),q.get('identity')||translate('allSources')],
    [translate('csvScope'),translate(({all:'allTraffic',internet:'internet',private:'private',unknown:'unknownTraffic'})[q.get('scope')])],
    ...[['protocol',q.get('source')==='proxy'?'httpMethod':'networkProtocol'],['action','transferAction'],['destinationip','filterDestIP'],['destinationport','filterDestPort'],['servername','Server Name'],['ruleid',snapshot.ruleNames?.[q.get('ruleid')]?'aclRuleName':'Rule ID']].filter(([key])=>q.get(key)).map(([key,label])=>[translate(label),key==='ruleid'?(snapshot.ruleNames?.[q.get(key)]||q.get(key)):key==='action'&&q.get('equivalentBlock')==='1'?'DENY / BLOCK':q.get(key)]),
    [translate('csvFrom'),stamp(q.get('from'))],
    [translate('csvTo'),stamp(q.get('to'))],
    [translate('reportSynced'),snapshot.lastSync?stamp(snapshot.lastSync):translate('reportNotSynced')],
    [translate('reportCoverage'),snapshot.coverage.records ? stamp(snapshot.coverage.from*1000)+' - '+stamp(snapshot.coverage.to*1000) : translate('noHistory')],
    []
  ];
  const summaryIndex=rows.length;
  rows.push([translate('summary')],
    [translate('csvReceived'),totals.received],
    [translate('csvSent'),totals.sent],
    [translate('reportTotalBytes'),total],
    [translate('reportRecords'),totals.records],
    [translate('reportRate'),total*8/seconds]);
  const afterSummary=rows.length;
  rows.push(
    [translate('reportMissing'),totals.missing],
    [translate('reportUnknown'),totals.unknown],
    [],[translate('reportNotes')],
    [translate('notice')], [translate('chartNote')],
    [translate('reportTimeNote',{zone})],
    [translate('reportSessionNote')],
    [translate('reportPrecision')]);
  for(const note of retentionNotes(snapshot,translate))rows.push([note]);
  const classificationIndex=snapshot.classification?rows.length+1:null;
  if(snapshot.classification){
    rows.push([], [translate('classificationTitle')], [translate('classificationHint')],
      [translate('trafficType'),translate('reportRecords'),translate('reportTotalBytes')]);
    for(const [key,value] of Object.entries(snapshot.classification)){
      const label=({internet:'confirmedInternet',private:'confirmedPrivate',unknown:'unknownTraffic'})[key]||key;
      rows.push([translate(label),value.records,value.bytes]);
    }
  }
  if(!snapshot.coverage.records) rows.push([translate('noHistoryHint')]);
  else rows.push([translate(new Date(q.get('from')).getTime()<snapshot.coverage.from*1000?'partialHistory':'fullHistory')]);
  if(totals.missing)rows.push([translate('missingNote',{n:totals.missing})]);
  if(totals.unknown)rows.push([translate('unknownNote',{n:totals.unknown})]);
  if(snapshot.importWarning)rows.push([snapshot.importWarning]);
  const hourly=[translate('csvHour'),translate('csvReceived'),translate('csvSent'),translate('reportTotalBytes')];
  const top=[translate('sourceIP'),translate('csvReceived'),translate('csvSent'),translate('reportTotalBytes'),translate('reportRecords')];
  const series=snapshot.series.map(x=>[stamp(x.ts*1000),x.received,x.sent,x.received+x.sent]);
  const ips=snapshot.top.map(x=>[x.label==='Neznámá IP'?translate('unknownIP'):x.label,x.received,x.sent,x.received+x.sent,x.records]);
  const summary={total,received:totals.received,sent:totals.sent,records:totals.records,rate:total*8/seconds};
  const chartHeading=[translate('chartTitle')],topHeading=[translate('topTitle')];
  const styles=new Map([[rows[0],'title'],[rows[summaryIndex],'section'],[rows[summaryIndex+3],'total'],
    [rows[afterSummary+3],'section'],[chartHeading,'section'],[topHeading,'section'],[hourly,'header'],[top,'header']]);
  if(classificationIndex!==null){
    styles.set(rows[classificationIndex],'section');
    styles.set(rows[classificationIndex+2],'header');
  }
  return {styles,period:{from:q.get('from'),to:q.get('to'),zone},summary,summaryIndex,afterSummary,classificationIndex,classification:snapshot.classification,metadata:rows, hourly,top,series,seriesTimes:snapshot.series.map(x=>x.ts*1000),ips, rows:[...rows,[],chartHeading,hourly,...series,[],topHeading,top,...ips]};
}

function reportCSV(rows) {
  const quote=value=>{
    if(typeof value==='number')return String(value);
    // Treat externally supplied labels as text, including leading whitespace/control characters.
    let text=String(value??'');
    if(/^[\s\u0000-\u001f]*[=+@-]/u.test(text))text="'"+text;
    return '"'+text.replaceAll('"','""')+'"';
  };
  return '\ufeff'+rows.map(row=>row.map(quote).join(';')).join('\r\n')+'\r\n';
}

function exportJoin(parts) {
  const out=new Uint8Array(parts.reduce((n,p)=>n+p.length,0));let at=0;
  for(const p of parts){out.set(p,at);at+=p.length}return out;
}
function exportBytes(size,write){const b=new Uint8Array(size);write(new DataView(b.buffer));return b}
function exportUTF16(text){return exportBytes(text.length*2,v=>{for(let i=0;i<text.length;i++)v.setUint16(i*2,text.charCodeAt(i),true)})}

// BIFF8 workbook in a Compound File Binary container, as specified in MS-XLS/MS-CFB.
// Strings are shared text cells, never formulas. No HTML disguised as .xls.
function reportXLS(rows,styles=new Map(),widths=[64,46,24,24,24],tableRoles=new Map()) {
  const record=(id,data=new Uint8Array())=>exportJoin([exportBytes(4,v=>{v.setUint16(0,id,true);v.setUint16(2,data.length,true)}),data]);
  const bof=type=>record(0x0809,exportBytes(16,v=>{v.setUint16(0,0x0600,true);v.setUint16(2,type,true);v.setUint16(4,0x0dbb,true);v.setUint16(6,1997,true);v.setUint32(8,0x41,true);v.setUint32(12,6,true)}));
  const font=(bold,color=0x7fff,height=210)=>record(0x0031,exportJoin([exportBytes(16,v=>{v.setUint16(0,height,true);v.setUint16(4,color,true);v.setUint16(6,bold?700:400,true);v.setUint8(14,5);v.setUint8(15,1)}),exportUTF16('Arial')]));
  const xf=(style,fontIndex=0,format=0,fill=0,horizontal=0,leftBorder=false,vertical=2)=>record(0x00e0,exportBytes(20,v=>{v.setUint16(0,fontIndex,true);v.setUint16(2,format,true);v.setUint16(4,style?0xfff5:1,true);v.setUint8(6,0x08|(vertical<<4)|horizontal);v.setUint8(9,0xfc);if(leftBorder)v.setUint32(10,2|(15<<16),true);if(fill){v.setUint32(14,1<<26,true);v.setUint16(18,fill|(0x41<<7),true)}}));
  const strings=[],indices=new Map();let stringCells=0;
  for(const row of rows)for(const value of row)if(typeof value!=='number'){
    const text=String(value??'');if(text.length>32767)throw Error('exportTooLarge');
    stringCells++;if(!indices.has(text)){indices.set(text,strings.length);strings.push(text)}
  }
  const sst=[];let buffer=exportBytes(8,v=>{v.setUint32(0,stringCells,true);v.setUint32(4,strings.length,true)}),sstId=0x00fc;
  const flushSST=()=>{sst.push(record(sstId,buffer));buffer=new Uint8Array();sstId=0x003c};
  for(const text of strings){
    if(buffer.length+3>8224)flushSST();
    buffer=exportJoin([buffer,exportBytes(3,v=>{v.setUint16(0,text.length,true);v.setUint8(2,1)})]);
    let at=0;
    while(at<text.length){
      let count=Math.min(Math.floor((8224-buffer.length)/2),text.length-at);
      if(count&&at+count<text.length&&/[\uD800-\uDBFF]/.test(text[at+count-1]))count--;
      if(!count){flushSST();buffer=new Uint8Array([1]);continue}
      buffer=exportJoin([buffer,exportUTF16(text.slice(at,at+count))]);at+=count;
      if(at<text.length){flushSST();buffer=new Uint8Array([1])}
    }
  }
  flushSST();
  const globals=[bof(5),record(0x0042,exportBytes(2,v=>v.setUint16(0,1200,true))),
    record(0x003d,exportBytes(18,v=>{v.setUint16(4,16000,true);v.setUint16(6,10000,true);v.setUint16(8,0x38,true);v.setUint16(14,1,true);v.setUint16(16,600,true)})),font(false),font(true,9),font(true,9,300),font(true,8),font(false,9)];
  // BIFF palette indices 8–13: navy, white, teal, slate, pale teal and pale blue.
  const colors=[[20,44,65],[255,255,255],[13,103,103],[52,77,98],[205,239,231],[237,244,249],[231,222,249],[101,137,156]];
  globals.push(record(0x0092,new Uint8Array([colors.length,0,...colors.flatMap(rgb=>[...rgb,0])])));
  for(let i=0;i<15;i++)globals.push(xf(true));
  const formats={};
  let rightHeader,dividedHeader;
  let index=15;
  for(const [role,fontIndex,fill] of [['body',0,0],['band',0,13],['title',2,8],['section',1,10],['subjectName',1,10],['sectionDetail',5,10],['header',1,11],['total',3,12],['received',0,12],['proxyReceived',0,12],['sent',0,14],['boldBody',3,0],['boldBand',3,13],['boldTotal',3,12]]){
    formats[role]=index;
    const vertical=role==='subjectName'||role==='sectionDetail'?1:2; // BIFF vertical alignment: center or bottom.
    for(const format of [0,3,4])globals.push(xf(false,role==='total'&&tableRoles.size&&format!==0?0:fontIndex,format,fill,0,role==='proxyReceived',vertical));
    index+=3;
    if(role==='header'){
      rightHeader=index++;
      globals.push(xf(false,fontIndex,0,fill,3));
      dividedHeader=index++;
      globals.push(xf(false,fontIndex,0,fill,3,true));
    }
  }
  globals.push(record(0x0293,exportBytes(4,v=>{v.setUint16(0,0x8000,true)})));
  const bound=offset=>record(0x0085,exportJoin([exportBytes(8,v=>{v.setUint32(0,offset,true);v.setUint8(6,6);v.setUint8(7,1)}),exportUTF16('Report')]));
  globals.push(...sst,bound(0),record(0x000a));
  const sheet=[bof(0x10),record(0x0200,exportBytes(14,v=>{v.setUint32(4,rows.length,true);v.setUint16(10,widths.length,true)}))];
  for(let c=0;c<widths.length;c++)sheet.push(record(0x007d,exportBytes(12,v=>{v.setUint16(0,c,true);v.setUint16(2,c,true);v.setUint16(4,widths[c]*256,true)})));
  if(rows.length>65536)throw Error('exportTooLarge');
  const merged=[];
  rows.forEach((row,r)=>{
    const headingWithDetail=row.length===2&&['title','section'].includes(styles.get(row));
    const mergeFrom=headingWithDetail?1:row.length===1?0:-1;
    const mergedWidth=mergeFrom>=0?widths.slice(mergeFrom).reduce((sum,width)=>sum+width,0):0;
    const count=Math.max(1,...row.map((v,c)=>String(v).split('\n').reduce((n,line)=>n+Math.max(1,Math.ceil(line.length/((c===mergeFrom?mergedWidth:widths[c])-2))),0)));
    sheet.push(record(0x0208,exportBytes(16,v=>{v.setUint16(0,r,true);v.setUint16(4,Math.max(1,row.length),true);v.setUint16(6,Math.min(8190,Math.max(styles.get(row)==='title'||r===0?550:360,count*280)),true);v.setUint32(12,0x0040,true)})));
    if(mergeFrom>=0)merged.push(exportBytes(8,v=>{v.setUint16(0,r,true);v.setUint16(2,r,true);v.setUint16(4,mergeFrom,true);v.setUint16(6,widths.length-1,true)}));
  });
  let columnRoles=[];
  rows.forEach((row,r)=>{
    if(!row.length)return;
    if(tableRoles.has(row))columnRoles=tableRoles.get(row);
    const role=styles.get(row)||(r===0?'title':row.length>1&&r%2?'band':'body');
    const width=['title','section','header','total'].includes(role)?widths.length:row.length;
    for(let c=0;c<width;c++){
      const value=row[c],numeric=typeof value==='number';
      let cellRole=numeric&&row.length===widths.length&&columnRoles[c]?columnRoles[c]:role;
      if(cellRole==='totalColumn')cellRole=role==='total'?'boldTotal':role==='band'?'boldBand':'boldBody';
      if(role==='section'&&row.length===2)cellRole=c===0?'subjectName':'sectionDetail';
      // Each report table starts with a text label followed by numeric metrics.
      const numericHeading=role==='header'&&c>0&&c<row.length;
      const headingFormat=columnRoles[c]==='proxyReceived'?dividedHeader:rightHeader;
      const format=numericHeading?headingFormat:formats[cellRole]+(numeric?(Number.isInteger(value)?1:2):0);
      const cell=exportBytes(6,v=>{v.setUint16(0,r,true);v.setUint16(2,c,true);v.setUint16(4,format,true)});
      if(c>=row.length)sheet.push(record(0x0201,cell));
      else if(numeric)sheet.push(record(0x0203,exportJoin([cell,exportBytes(8,v=>v.setFloat64(0,value,true))])));
      else sheet.push(record(0x00fd,exportJoin([cell,exportBytes(4,v=>v.setUint32(0,indices.get(String(value??'')),true))])));
    }
  });
  if(merged.length)sheet.push(record(0x00e5,exportJoin([exportBytes(2,v=>v.setUint16(0,merged.length,true)),...merged])));
  sheet.push(record(0x023e,exportBytes(18,v=>{v.setUint16(0,0x06b6,true);v.setUint16(10,64,true)})),record(0x000a));
  const offset=globals.reduce((n,p)=>n+p.length,0);globals[globals.length-2]=bound(offset);
  const workbook=exportJoin([...globals,...sheet]);
  const n=Math.ceil(Math.max(4096,workbook.length)/512);
  let fats=1;while(fats*128<n+1+fats)fats++;
  if(fats>109)throw Error('exportTooLarge');
  const FREE=0xffffffff,END=0xfffffffe,FAT=0xfffffffd;
  const header=exportBytes(512,v=>{
    [0xe011cfd0,0xe11ab1a1].forEach((x,i)=>v.setUint32(i*4,x,true));
    v.setUint16(24,0x3e,true);v.setUint16(26,3,true);v.setUint16(28,0xfffe,true);v.setUint16(30,9,true);v.setUint16(32,6,true);
    v.setUint32(44,fats,true);v.setUint32(48,n,true);v.setUint32(56,4096,true);v.setUint32(60,END,true);v.setUint32(68,END,true);
    for(let i=0;i<109;i++)v.setUint32(76+i*4,i<fats?n+1+i:FREE,true);
  });
  const directory=exportBytes(512,v=>{
    const entry=(at,name,type,start,size,child)=>{
      const text=exportUTF16(name+'\0');new Uint8Array(v.buffer).set(text,at);
      v.setUint16(at+64,text.length,true);v.setUint8(at+66,type);v.setUint8(at+67,1);
      v.setUint32(at+68,FREE,true);v.setUint32(at+72,FREE,true);v.setUint32(at+76,child,true);v.setUint32(at+116,start,true);v.setUint32(at+120,size,true);
    };
    entry(0,'Root Entry',5,END,0,1);entry(128,'Workbook',2,0,Math.max(4096,workbook.length),FREE);
  });
  const fat=exportBytes(fats*512,v=>{for(let i=0;i<fats*128;i++)v.setUint32(i*4,i<n?(i===n-1?END:i+1):i===n?END:i<n+1+fats?FAT:FREE,true)});
  return exportJoin([header,workbook,new Uint8Array(n*512-workbook.length),directory,fat]);
}

// A4 PDF with browser-rendered Unicode text and charts; no remote fonts or libraries.
// JPEG page images keep Czech glyphs identical to the UI on every PDF viewer.
function reportPDF(documents, translate, formatTime, formatBytes) {
  const W=1240,H=1754,M=80,pages=[null],links=[],sections=[];
  const sourceName=doc=>doc.title||doc.metadata.find(row=>row[0]===translate('csvSource'))?.[1];
  const reportTitle=documents.length>1?translate('reportBoth'):
    [translate('reportTitle'),sourceName(documents[0])].filter(Boolean).join(' · ');
  const {from,to,zone}=documents[0].period;
  const english=language==='en';
  const periodFormat=new Intl.DateTimeFormat(english?'en-US':'cs-CZ',{
    timeZone:zone,year:'numeric',month:english?'short':'numeric',day:'numeric',
    hour:'numeric',minute:'2-digit',hourCycle:english?'h12':'h23'
  });
  const footerTitle=reportTitle+' · '+periodFormat.formatRange(new Date(from),new Date(to));
  let canvas,ctx,y,sourceTitle;
  const page=()=>{
    canvas=document.createElement('canvas');canvas.width=W;canvas.height=H;
    ctx=canvas.getContext('2d');ctx.fillStyle='#101c2c';ctx.fillRect(0,0,W,H);
    ctx.fillStyle='#70dfc9';ctx.font='bold 20px sans-serif';ctx.fillText('CISCO SECURE ACCESS / CSA TRAFFIC',M,55);y=118;
  };
  const drawFooter=pageIndex=>{
    ctx.fillStyle='#9bb0c6';ctx.font='18px sans-serif';
    ctx.fillText(footerTitle,M,H-40);
    if(pageIndex>0)links.push({page:pageIndex,x:M-6,y:H-65,w:ctx.measureText(footerTitle).width+12,h:38,target:0,top:0});
    ctx.textAlign='right';ctx.fillText(String(pageIndex+1),W-M,H-40);ctx.textAlign='left';
  };
  const finish=()=>{
    drawFooter(pages.length);
    pages.push(canvas.toDataURL('image/jpeg',0.94));
  };
  const space=height=>{if(y+height>H-85){finish();page()}};
  const sectionHeading=(label,color,bodyHeight,source=false)=>{
    const height=source?64:48;
    space(height+36+bodyHeight);
    const top=y-8;
    sections.push({label:source?translate('reportTitle'):label,color,sourceTitle,target:pages.length,top:top-8});
    ctx.fillStyle=source?'#20394a':'#1b2c40';
    ctx.fillRect(M,top,W-2*M,height);
    ctx.fillStyle=color;
    ctx.fillRect(M,top,5,height);
    ctx.font=source?'bold 36px sans-serif':'bold 26px sans-serif';
    ctx.fillText(label,M+20,top+(source?44:33),W-2*M-40);
    y=top+height+40;
  };
  const lines=(text,width)=>{
    const result=[];
    for(const sourceLine of String(text).split('\n')){
      let line='';
      for(const word of sourceLine.split(/\s+/)){
        if(line&&ctx.measureText(line+' '+word).width>width){result.push(line);line=''}
        // Fall back to character wrapping only for a single oversized label.
        if(ctx.measureText(word).width>width){
          for(const char of word){if(ctx.measureText(line+char).width>width){result.push(line);line=''}line+=char}
        }else line+=(line?' ':'')+word;
      }result.push(line);
    }return result;
  };
  const paragraph=(text,italic=false)=>{
    const font=italic?'italic 22px sans-serif':'22px sans-serif';
    ctx.font=font;
    for(const line of lines(text,W-2*M)){
      space(32);
      ctx.font=font;ctx.fillStyle='#c3d1e0';
      ctx.fillText(line,M,y);y+=32;
    }
    y+=8;
  };
  const table=(heading,rows,widths)=>{
    const header=()=>{space(72);ctx.fillStyle='#23384a';ctx.fillRect(M,y-24,W-2*M,42);ctx.font='bold 17px sans-serif';ctx.fillStyle='#a7eddf';let x=M+10;heading.forEach((h,i)=>{ctx.fillText(h,x,y,widths[i]-20);x+=widths[i]});y+=18};header();
    const lineHeight=27, padding=8;
    for(const [index,row] of rows.entries()){
      ctx.font='19px sans-serif';
      const cells=row.map((value,i)=>lines(value,widths[i]-24));
      const height=Math.max(...cells.map(cell=>cell.length))*lineHeight+2*padding;
      if(y+height>H-85){finish();page();header()}
      if(index%2===1){
        ctx.fillStyle='#162638';
        ctx.fillRect(M,y,W-2*M,height);
      }
      let x=M+10;
      ctx.font='19px sans-serif';
      ctx.textBaseline='middle';
      ctx.fillStyle='#d0deec';
      cells.forEach((cell,i)=>{
        const firstCenter=y+(height-(cell.length-1)*lineHeight)/2;
        cell.forEach((line,j)=>ctx.fillText(line,x,firstCenter+j*lineHeight));
        x+=widths[i];
      });
      ctx.textBaseline='alphabetic';
      y+=height;
      ctx.fillStyle='#314356';
      ctx.fillRect(M,y-1,W-2*M,1);
    }y+=25;
  };
  const drawCards=(cards,columns)=>{
    const gap=14,height=122,width=(W-2*M-(columns-1)*gap)/columns;
    for(const [index,[label,value,hint,accent]] of cards.entries()){
      const x=M+(index%columns)*(width+gap),top=y+Math.floor(index/columns)*(height+gap);
      ctx.fillStyle=label==='total'?'#143d40':'#192b3e';
      ctx.fillRect(x,top,width,height);
      ctx.fillStyle=accent;ctx.fillRect(x,top,4,height);
      ctx.font='20px sans-serif';ctx.fillText(translate(label),x+22,top+30,width-44);
      ctx.fillStyle='#eef4fc';ctx.font='bold 34px sans-serif';
      ctx.fillText(value,x+22,top+75,width-44);
      ctx.font='17px sans-serif';ctx.fillStyle='#b9ccdc';
      ctx.fillText(hint,x+22,top+105,width-44);
    }
    const rows=Math.ceil(cards.length/columns);
    y+=rows*height+(rows-1)*gap+32;
  };
  for(const documentData of documents){
    sourceTitle=sourceName(documentData)||translate('reportTitle');
    page();sectionHeading(sourceTitle,'#70dfc9',48,true);
    const numberFormat=new Intl.NumberFormat(language==='en'?'en-GB':'cs-CZ',{maximumFractionDigits:2});
    let inMeasurementNotes=false;
    for(let i=1;i<documentData.metadata.length;i++){
      const row=documentData.metadata[i];
      if(i===documentData.summaryIndex){
        sectionHeading(row[0],'#70dfc9',290);
        const summary=documentData.summary;
        const exact=n=>numberFormat.format(n)+' B';
        const cards=[
          ['total',formatBytes(summary.total),translate('recordCount',{n:numberFormat.format(summary.records)})+' · '+exact(summary.total),'#78e5d1'],
          ['receivedData',formatBytes(summary.received),exact(summary.received),'#49ddc2'],
          ['sentData',formatBytes(summary.sent),exact(summary.sent),'#b59aff'],
          ['averageRate',rate(summary.rate),translate('averageHint'),'#aac1de']
        ];
        drawCards(cards,2);
        i=documentData.afterSummary-1;
        continue;
      }
      if(i===documentData.classificationIndex){
        inMeasurementNotes=false;
        const groups=documentData.classification;
        const cards=[
          ['internet',[groups.internet,groups.mappedInternet],'#71d9ff'],
          ['private',[groups.private,groups.mappedPrivate],'#b59aff'],
          ['unknownTraffic',[groups.unknown],'#f4cb83']
        ].map(([label,parts,color])=>{
          const count=parts.reduce((sum,part)=>sum+part.records,0);
          const volume=parts.reduce((sum,part)=>sum+part.bytes,0);
          return [label,formatBytes(volume),translate('recordCount',{n:numberFormat.format(count)}),color];
        });
        const hint=translate('classificationHint');
        ctx.font='22px sans-serif';
        sectionHeading(translate('trafficType'),'#bca8ff',230+32*lines(hint,W-2*M).length);
        paragraph(hint);drawCards(cards,3);
        const headerIndex=i+2,groupCount=Object.keys(groups).length;
        table(documentData.metadata[headerIndex],documentData.metadata.slice(headerIndex+1,headerIndex+1+groupCount)
          .map(([label,count,volume])=>[label,numberFormat.format(count),numberFormat.format(volume)]),[530,250,300]);
        i=headerIndex+groupCount;
        continue;
      }
      if(!row.length){y+=12;continue}
      if(row.length===1 && row[0]===translate('reportNotes')){
        inMeasurementNotes=true;
        sectionHeading(row[0],'#f4cb83',80);
        continue;
      }
      paragraph(row.map(v=>typeof v==='number'?numberFormat.format(v):v).join(': '),inMeasurementNotes);
    }
    const panelGap=36;
    const plotHeight=250;
    const received=[1,'received','#49ddc2'],sent=[2,'sent','#b59aff'];
    const charts=[[received],[sent],[received,sent]];
    sectionHeading(translate('chartTitle'),'#75dbdf',98+charts.length*(plotHeight+44)+(charts.length-1)*panelGap);
    const series=documentData.series;
    const left=M+110,right=W-M,dx=(right-left)/Math.max(1,series.length);
    ctx.font='17px sans-serif';ctx.fillStyle='#b6c8da';
    ctx.fillText(translate('chartSeparateScales'),M,y+16);
    let bottom=y+24;
    for(const [panelIndex,layers] of charts.entries()){
      const combined=layers.length>1;
      const [column,key,color]=combined?[3,'combinedChart','#e2ecf6']:layers[0];
      if(panelIndex>0){
        ctx.fillStyle='#283c50';
        ctx.fillRect(M,bottom+panelGap/2+4,right-M,1);
        bottom+=panelGap;
      }
      ctx.font='bold 19px sans-serif';ctx.fillStyle=color;
      ctx.fillText(translate(key),left,bottom+24);
      bottom+=44+plotHeight;
      const peak=series.reduce((largest,row)=>Math.max(largest,row[column]),0);
      const maximum=Math.max(2,peak);
      const intervals=Math.min(4,maximum);
      ctx.font='17px sans-serif';
      for(let tick=0;tick<=intervals;tick++){
        const yy=bottom-tick*plotHeight/intervals;
        ctx.strokeStyle='#364759';ctx.beginPath();ctx.moveTo(left,yy);ctx.lineTo(right,yy);ctx.stroke();
        ctx.fillStyle='#b6c8da';ctx.fillText(formatBytes(maximum*tick/intervals),M,yy+5);
      }
      series.forEach((row,index)=>{
        let top=bottom;
        for(const [valueColumn,,layerColor] of layers){
          const height=row[valueColumn]/maximum*plotHeight;
          top-=height;
          ctx.fillStyle=layerColor;
          if(height>0)ctx.fillRect(left+index*dx,top,dx*.85,height);
        }
      });
    }
    const ticks=Math.min(5,series.length);
    let previousEnd=left-20;
    for(let tick=0;tick<ticks;tick++){
      const index=Math.round(tick*(series.length-1)/Math.max(1,ticks-1));
      const label=formatTime(documentData.seriesTimes[index]);
      const width=ctx.measureText(label).width;
      const x=Math.max(left,Math.min(right-width,left+(index+0.5)*dx-width/2));
      if(x<previousEnd+16)continue;
      ctx.fillStyle='#b6c8da';ctx.fillText(label,x,bottom+30);previousEnd=x+width;
    }
    y=bottom+74;
    sectionHeading(translate('topTitle'),'#90caff',120);table(documentData.top,documentData.ips.map(r=>r.map(String)),[360,180,180,180,180]);
    sectionHeading(translate('hourlyVolume'),'#aebfff',120);table(documentData.hourly,series.map(r=>r.map(String)),[420,220,220,220]);
    finish();
  }
  page();ctx.font='bold 44px sans-serif';ctx.fillStyle='#eef4fc';ctx.fillText(translate('pdfContents'),M,y+26);y+=100;
  let previousSource;
  for(const entry of sections){
    if(previousSource!==entry.sourceTitle){
      ctx.font='bold 24px sans-serif';ctx.fillStyle='#70dfc9';ctx.fillText(entry.sourceTitle,M,y);y+=32;
      previousSource=entry.sourceTitle;
    }
    ctx.fillStyle='#192b3e';ctx.fillRect(M,y-3,W-2*M,49);
    ctx.fillStyle=entry.color;ctx.fillRect(M,y-3,4,49);
    ctx.font='22px sans-serif';ctx.fillText(entry.label,M+20,y+29);
    ctx.textAlign='right';ctx.fillText(String(entry.target+1),W-M-20,y+29);ctx.textAlign='left';
    links.push({...entry,page:0,x:M,y:y-3,w:W-2*M,h:49});
    y+=57;
    if(entry.label===translate('hourlyVolume'))y+=32;
  }
  drawFooter(0);
  pages[0]=canvas.toDataURL('image/jpeg',0.94);
  return reportPDFPages(pages,W,H,links);
}

function reportPDFPages(pages,width,height,links=[]) {
  const encode=text=>new TextEncoder().encode(text),objects=[];
  const stream=(dictionary,bytes)=>exportJoin([encode('<< '+dictionary+' /Length '+bytes.length+' >>\nstream\n'),bytes,encode('\nendstream')]);
  objects.push(encode('<< /Type /Catalog /Pages 2 0 R >>'));
  objects.push(encode('<< /Type /Pages /Count '+pages.length+' /Kids ['+pages.map((_,i)=>(3+i*3)+' 0 R').join(' ')+'] >>'));
  const annots=pages.map(()=>[]);
  const annotationBase=3+3*pages.length;
  links.forEach((link,index)=>annots[link.page].push((annotationBase+index)+' 0 R'));
  pages.forEach((url,i)=>{
    const id=3+i*3,base64=url.split(',')[1],raw=atob(base64),bytes=Uint8Array.from(raw,c=>c.charCodeAt(0));
    objects.push(encode('<< /Type /Page /Parent 2 0 R /Annots ['+annots[i].join(' ')+'] /MediaBox [0 0 595.28 841.89] /Resources << /XObject << /Image '+(id+1)+' 0 R >> >> /Contents '+(id+2)+' 0 R >>'));
    objects.push(stream('/Type /XObject /Subtype /Image /Width '+width+' /Height '+height+' /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode',bytes));
    objects.push(stream('',encode('q 595.28 0 0 841.89 0 0 cm /Image Do Q')));
  });
  const px=x=>(x*595.28/width).toFixed(2),py=y=>((height-y)*841.89/height).toFixed(2);
  for(const {x,y,w,h,target,top} of links){
    objects.push(encode('<< /Type /Annot /Subtype /Link /Rect ['+[px(x),py(y+h),px(x+w),py(y)].join(' ')+'] /Border [0 0 0] /Dest ['+(3+3*target)+' 0 R /FitH '+py(top)+'] >>'));
  }
  const parts=[encode('%PDF-1.4\n%CSA\n')],offsets=[0];let length=parts[0].length;
  objects.forEach((object,i)=>{offsets.push(length);const bytes=exportJoin([encode((i+1)+' 0 obj\n'),object,encode('\nendobj\n')]);parts.push(bytes);length+=bytes.length});
  parts.push(encode('xref\n0 '+offsets.length+'\n0000000000 65535 f \n'+offsets.slice(1).map(n=>String(n).padStart(10,'0')+' 00000 n \n').join('')+'trailer\n<< /Size '+offsets.length+' /Root 1 0 R >>\nstartxref\n'+length+'\n%%EOF\n'));
  return exportJoin(parts);
}

function otherReportQuery(applied){
  const q=new URLSearchParams(applied);
  const proxy=applied.get('source')==='firewall';
  q.set('source',proxy?'proxy':'firewall');
  // The protocol control stores an IP protocol or an HTTP method depending on the tab.
  q.delete('protocol');
  const action=(q.get('action')||'').toUpperCase();
  if(proxy && action==='ALLOW')q.set('action','ALLOWED');
  if(proxy && ['DENY','BLOCK'].includes(action))q.set('action','BLOCKED');
  if(!proxy && action==='ALLOWED')q.set('action','ALLOW');
  if(!proxy && action==='BLOCKED')q.set('equivalentBlock','1');
  return q;
}

let exportBusy=false;
async function downloadReport(format) {
  if(!current||loading||exportBusy)return;
  const snapshot={...current,timeZone,query:new URLSearchParams(current.query),importWarning:lastStatus?.error?t('importError',{error:translateError(lastStatus.error)}):lastStatus?.running?t('reportImportRunning'):''};
  const both=$('#report-both').checked;
  const request=requestNo;
  const generated=new Date();
  exportBusy=true;
  updateExportButtons();
  try {
    let sections=[snapshot];
    if(both){
      $('#export-status').textContent=t('reportBuilding');
      const query=otherReportQuery(snapshot.query);
      const other=await api('/api/report?'+query);
      if(request!==requestNo||!current)return;
      const second={...other,query,timeZone:snapshot.timeZone,importWarning:snapshot.importWarning};
      sections=query.get('source')==='proxy'?[snapshot,second]:[second,snapshot];
    }
    const docs=sections.map(section=>{
      const doc=reportDocument(section,t,generated);
      if(both){
        doc.title=t(section.query.get('source')==='proxy'?'proxy':'firewall');
        doc.metadata.push([t('reportFilterNote')]);
        const heading=[doc.title];
        doc.styles.set(heading,'title');
        doc.rows.unshift(heading,[t('reportFilterNote')]);
      }
      return doc;
    });
    const rows=docs.flatMap((doc,i)=>i?[[],...doc.rows]:doc.rows);
    const content=format==='csv'?reportCSV(rows):format==='xls'?reportXLS(rows,new Map(docs.flatMap(doc=>[...doc.styles]))):reportPDF(docs,t,chartDateFormatter(snapshot.timeZone).format,bytes);
    const mime={csv:'text/csv;charset=utf-8',xls:'application/vnd.ms-excel',pdf:'application/pdf'}[format];
    const url=URL.createObjectURL(new Blob([content],{type:mime})),a=document.createElement('a');
    a.href=url;a.download='csa-traffic-'+(both?'complete-':'')+wallValue(new Date(snapshot.query.get('from')),snapshot.timeZone).slice(0,10)+'.'+format;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  }catch(_){error('exportFailed')}
  finally{exportBusy=false;$('#export-status').textContent='';updateExportButtons()}
}
