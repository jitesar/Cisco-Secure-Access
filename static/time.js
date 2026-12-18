'use strict';
const TIME_ZONE_KEY='csa-time-zone';
function validTimeZone(value){
  if(typeof value!=='string'||value.length>100)return false;
  try{new Intl.DateTimeFormat('en',{timeZone:value});return true}catch(_){return false}
}
let timeZone='Europe/Prague';
try{const stored=localStorage.getItem(TIME_ZONE_KEY);if(validTimeZone(stored))timeZone=stored}catch(_){}
// Territory associations from the public-domain IANA tzdb zone.tab.
// A zone has no intrinsic language; Intl.Locale supplies the territory's default
// regional convention. UTC and unmapped aliases use international 24-hour time.
const ZONE_TERRITORIES={"Europe/Andorra":"AD","Asia/Dubai":"AE","Asia/Kabul":"AF","America/Antigua":"AG","America/Anguilla":"AI","Europe/Tirane":"AL","Asia/Yerevan":"AM","Africa/Luanda":"AO","Antarctica/McMurdo":"AQ","Antarctica/Casey":"AQ","Antarctica/Davis":"AQ","Antarctica/DumontDUrville":"AQ","Antarctica/Mawson":"AQ","Antarctica/Palmer":"AQ","Antarctica/Rothera":"AQ","Antarctica/Syowa":"AQ","Antarctica/Troll":"AQ","Antarctica/Vostok":"AQ","America/Argentina/Buenos_Aires":"AR","America/Argentina/Cordoba":"AR","America/Argentina/Salta":"AR","America/Argentina/Jujuy":"AR","America/Argentina/Tucuman":"AR","America/Argentina/Catamarca":"AR","America/Argentina/La_Rioja":"AR","America/Argentina/San_Juan":"AR","America/Argentina/Mendoza":"AR","America/Argentina/San_Luis":"AR","America/Argentina/Rio_Gallegos":"AR","America/Argentina/Ushuaia":"AR","Pacific/Pago_Pago":"AS","Europe/Vienna":"AT","Australia/Lord_Howe":"AU","Antarctica/Macquarie":"AU","Australia/Hobart":"AU","Australia/Melbourne":"AU","Australia/Sydney":"AU","Australia/Broken_Hill":"AU","Australia/Brisbane":"AU","Australia/Lindeman":"AU","Australia/Adelaide":"AU","Australia/Darwin":"AU","Australia/Perth":"AU","Australia/Eucla":"AU","America/Aruba":"AW","Europe/Mariehamn":"AX","Asia/Baku":"AZ","Europe/Sarajevo":"BA","America/Barbados":"BB","Asia/Dhaka":"BD","Europe/Brussels":"BE","Africa/Ouagadougou":"BF","Europe/Sofia":"BG","Asia/Bahrain":"BH","Africa/Bujumbura":"BI","Africa/Porto-Novo":"BJ","America/St_Barthelemy":"BL","Atlantic/Bermuda":"BM","Asia/Brunei":"BN","America/La_Paz":"BO","America/Kralendijk":"BQ","America/Noronha":"BR","America/Belem":"BR","America/Fortaleza":"BR","America/Recife":"BR","America/Araguaina":"BR","America/Maceio":"BR","America/Bahia":"BR","America/Sao_Paulo":"BR","America/Campo_Grande":"BR","America/Cuiaba":"BR","America/Santarem":"BR","America/Porto_Velho":"BR","America/Boa_Vista":"BR","America/Manaus":"BR","America/Eirunepe":"BR","America/Rio_Branco":"BR","America/Nassau":"BS","Asia/Thimphu":"BT","Africa/Gaborone":"BW","Europe/Minsk":"BY","America/Belize":"BZ","America/St_Johns":"CA","America/Halifax":"CA","America/Glace_Bay":"CA","America/Moncton":"CA","America/Goose_Bay":"CA","America/Blanc-Sablon":"CA","America/Toronto":"CA","America/Iqaluit":"CA","America/Atikokan":"CA","America/Winnipeg":"CA","America/Resolute":"CA","America/Rankin_Inlet":"CA","America/Regina":"CA","America/Swift_Current":"CA","America/Edmonton":"CA","America/Cambridge_Bay":"CA","America/Inuvik":"CA","America/Vancouver":"CA","America/Creston":"CA","America/Dawson_Creek":"CA","America/Fort_Nelson":"CA","America/Whitehorse":"CA","America/Dawson":"CA","Indian/Cocos":"CC","Africa/Kinshasa":"CD","Africa/Lubumbashi":"CD","Africa/Bangui":"CF","Africa/Brazzaville":"CG","Europe/Zurich":"CH","Africa/Abidjan":"CI","Pacific/Rarotonga":"CK","America/Santiago":"CL","America/Coyhaique":"CL","America/Punta_Arenas":"CL","Pacific/Easter":"CL","Africa/Douala":"CM","Asia/Shanghai":"CN","Asia/Urumqi":"CN","America/Bogota":"CO","America/Costa_Rica":"CR","America/Havana":"CU","Atlantic/Cape_Verde":"CV","America/Curacao":"CW","Indian/Christmas":"CX","Asia/Nicosia":"CY","Asia/Famagusta":"CY","Europe/Prague":"CZ","Europe/Berlin":"DE","Europe/Busingen":"DE","Africa/Djibouti":"DJ","Europe/Copenhagen":"DK","America/Dominica":"DM","America/Santo_Domingo":"DO","Africa/Algiers":"DZ","America/Guayaquil":"EC","Pacific/Galapagos":"EC","Europe/Tallinn":"EE","Africa/Cairo":"EG","Africa/El_Aaiun":"EH","Africa/Asmara":"ER","Europe/Madrid":"ES","Africa/Ceuta":"ES","Atlantic/Canary":"ES","Africa/Addis_Ababa":"ET","Europe/Helsinki":"FI","Pacific/Fiji":"FJ","Atlantic/Stanley":"FK","Pacific/Chuuk":"FM","Pacific/Pohnpei":"FM","Pacific/Kosrae":"FM","Atlantic/Faroe":"FO","Europe/Paris":"FR","Africa/Libreville":"GA","Europe/London":"GB","America/Grenada":"GD","Asia/Tbilisi":"GE","America/Cayenne":"GF","Europe/Guernsey":"GG","Africa/Accra":"GH","Europe/Gibraltar":"GI","America/Nuuk":"GL","America/Danmarkshavn":"GL","America/Scoresbysund":"GL","America/Thule":"GL","Africa/Banjul":"GM","Africa/Conakry":"GN","America/Guadeloupe":"GP","Africa/Malabo":"GQ","Europe/Athens":"GR","Atlantic/South_Georgia":"GS","America/Guatemala":"GT","Pacific/Guam":"GU","Africa/Bissau":"GW","America/Guyana":"GY","Asia/Hong_Kong":"HK","America/Tegucigalpa":"HN","Europe/Zagreb":"HR","America/Port-au-Prince":"HT","Europe/Budapest":"HU","Asia/Jakarta":"ID","Asia/Pontianak":"ID","Asia/Makassar":"ID","Asia/Jayapura":"ID","Europe/Dublin":"IE","Asia/Jerusalem":"IL","Europe/Isle_of_Man":"IM","Asia/Kolkata":"IN","Indian/Chagos":"IO","Asia/Baghdad":"IQ","Asia/Tehran":"IR","Atlantic/Reykjavik":"IS","Europe/Rome":"IT","Europe/Jersey":"JE","America/Jamaica":"JM","Asia/Amman":"JO","Asia/Tokyo":"JP","Africa/Nairobi":"KE","Asia/Bishkek":"KG","Asia/Phnom_Penh":"KH","Pacific/Tarawa":"KI","Pacific/Kanton":"KI","Pacific/Kiritimati":"KI","Indian/Comoro":"KM","America/St_Kitts":"KN","Asia/Pyongyang":"KP","Asia/Seoul":"KR","Asia/Kuwait":"KW","America/Cayman":"KY","Asia/Almaty":"KZ","Asia/Qyzylorda":"KZ","Asia/Qostanay":"KZ","Asia/Aqtobe":"KZ","Asia/Aqtau":"KZ","Asia/Atyrau":"KZ","Asia/Oral":"KZ","Asia/Vientiane":"LA","Asia/Beirut":"LB","America/St_Lucia":"LC","Europe/Vaduz":"LI","Asia/Colombo":"LK","Africa/Monrovia":"LR","Africa/Maseru":"LS","Europe/Vilnius":"LT","Europe/Luxembourg":"LU","Europe/Riga":"LV","Africa/Tripoli":"LY","Africa/Casablanca":"MA","Europe/Monaco":"MC","Europe/Chisinau":"MD","Europe/Podgorica":"ME","America/Marigot":"MF","Indian/Antananarivo":"MG","Pacific/Majuro":"MH","Pacific/Kwajalein":"MH","Europe/Skopje":"MK","Africa/Bamako":"ML","Asia/Yangon":"MM","Asia/Ulaanbaatar":"MN","Asia/Hovd":"MN","Asia/Macau":"MO","Pacific/Saipan":"MP","America/Martinique":"MQ","Africa/Nouakchott":"MR","America/Montserrat":"MS","Europe/Malta":"MT","Indian/Mauritius":"MU","Indian/Maldives":"MV","Africa/Blantyre":"MW","America/Mexico_City":"MX","America/Cancun":"MX","America/Merida":"MX","America/Monterrey":"MX","America/Matamoros":"MX","America/Chihuahua":"MX","America/Ciudad_Juarez":"MX","America/Ojinaga":"MX","America/Mazatlan":"MX","America/Bahia_Banderas":"MX","America/Hermosillo":"MX","America/Tijuana":"MX","Asia/Kuala_Lumpur":"MY","Asia/Kuching":"MY","Africa/Maputo":"MZ","Africa/Windhoek":"NA","Pacific/Noumea":"NC","Africa/Niamey":"NE","Pacific/Norfolk":"NF","Africa/Lagos":"NG","America/Managua":"NI","Europe/Amsterdam":"NL","Europe/Oslo":"NO","Asia/Kathmandu":"NP","Pacific/Nauru":"NR","Pacific/Niue":"NU","Pacific/Auckland":"NZ","Pacific/Chatham":"NZ","Asia/Muscat":"OM","America/Panama":"PA","America/Lima":"PE","Pacific/Tahiti":"PF","Pacific/Marquesas":"PF","Pacific/Gambier":"PF","Pacific/Port_Moresby":"PG","Pacific/Bougainville":"PG","Asia/Manila":"PH","Asia/Karachi":"PK","Europe/Warsaw":"PL","America/Miquelon":"PM","Pacific/Pitcairn":"PN","America/Puerto_Rico":"PR","Asia/Gaza":"PS","Asia/Hebron":"PS","Europe/Lisbon":"PT","Atlantic/Madeira":"PT","Atlantic/Azores":"PT","Pacific/Palau":"PW","America/Asuncion":"PY","Asia/Qatar":"QA","Indian/Reunion":"RE","Europe/Bucharest":"RO","Europe/Belgrade":"RS","Europe/Kaliningrad":"RU","Europe/Moscow":"RU","Europe/Simferopol":"UA","Europe/Kirov":"RU","Europe/Volgograd":"RU","Europe/Astrakhan":"RU","Europe/Saratov":"RU","Europe/Ulyanovsk":"RU","Europe/Samara":"RU","Asia/Yekaterinburg":"RU","Asia/Omsk":"RU","Asia/Novosibirsk":"RU","Asia/Barnaul":"RU","Asia/Tomsk":"RU","Asia/Novokuznetsk":"RU","Asia/Krasnoyarsk":"RU","Asia/Irkutsk":"RU","Asia/Chita":"RU","Asia/Yakutsk":"RU","Asia/Khandyga":"RU","Asia/Vladivostok":"RU","Asia/Ust-Nera":"RU","Asia/Magadan":"RU","Asia/Sakhalin":"RU","Asia/Srednekolymsk":"RU","Asia/Kamchatka":"RU","Asia/Anadyr":"RU","Africa/Kigali":"RW","Asia/Riyadh":"SA","Pacific/Guadalcanal":"SB","Indian/Mahe":"SC","Africa/Khartoum":"SD","Europe/Stockholm":"SE","Asia/Singapore":"SG","Atlantic/St_Helena":"SH","Europe/Ljubljana":"SI","Arctic/Longyearbyen":"SJ","Europe/Bratislava":"SK","Africa/Freetown":"SL","Europe/San_Marino":"SM","Africa/Dakar":"SN","Africa/Mogadishu":"SO","America/Paramaribo":"SR","Africa/Juba":"SS","Africa/Sao_Tome":"ST","America/El_Salvador":"SV","America/Lower_Princes":"SX","Asia/Damascus":"SY","Africa/Mbabane":"SZ","America/Grand_Turk":"TC","Africa/Ndjamena":"TD","Indian/Kerguelen":"TF","Africa/Lome":"TG","Asia/Bangkok":"TH","Asia/Dushanbe":"TJ","Pacific/Fakaofo":"TK","Asia/Dili":"TL","Asia/Ashgabat":"TM","Africa/Tunis":"TN","Pacific/Tongatapu":"TO","Europe/Istanbul":"TR","America/Port_of_Spain":"TT","Pacific/Funafuti":"TV","Asia/Taipei":"TW","Africa/Dar_es_Salaam":"TZ","Europe/Kyiv":"UA","Africa/Kampala":"UG","Pacific/Midway":"UM","Pacific/Wake":"UM","America/New_York":"US","America/Detroit":"US","America/Kentucky/Louisville":"US","America/Kentucky/Monticello":"US","America/Indiana/Indianapolis":"US","America/Indiana/Vincennes":"US","America/Indiana/Winamac":"US","America/Indiana/Marengo":"US","America/Indiana/Petersburg":"US","America/Indiana/Vevay":"US","America/Chicago":"US","America/Indiana/Tell_City":"US","America/Indiana/Knox":"US","America/Menominee":"US","America/North_Dakota/Center":"US","America/North_Dakota/New_Salem":"US","America/North_Dakota/Beulah":"US","America/Denver":"US","America/Boise":"US","America/Phoenix":"US","America/Los_Angeles":"US","America/Anchorage":"US","America/Juneau":"US","America/Sitka":"US","America/Metlakatla":"US","America/Yakutat":"US","America/Nome":"US","America/Adak":"US","Pacific/Honolulu":"US","America/Montevideo":"UY","Asia/Samarkand":"UZ","Asia/Tashkent":"UZ","Europe/Vatican":"VA","America/St_Vincent":"VC","America/Caracas":"VE","America/Tortola":"VG","America/St_Thomas":"VI","Asia/Ho_Chi_Minh":"VN","Pacific/Efate":"VU","Pacific/Wallis":"WF","Pacific/Apia":"WS","Asia/Aden":"YE","Indian/Mayotte":"YT","Africa/Johannesburg":"ZA","Africa/Lusaka":"ZM","Africa/Harare":"ZW"};
let canonicalTerritories=null;
function timeZoneLocale(zone=timeZone){
  if(language==='cs')return 'cs-CZ';
  if(!canonicalTerritories){
    canonicalTerritories={...ZONE_TERRITORIES};
    for(const [name,territory] of Object.entries(ZONE_TERRITORIES)){
      try{canonicalTerritories[new Intl.DateTimeFormat('en',{timeZone:name}).resolvedOptions().timeZone]=territory}catch(_){}
    }
  }
  let territory=canonicalTerritories[zone];
  if(!territory){try{territory=canonicalTerritories[new Intl.DateTimeFormat('en',{timeZone:zone}).resolvedOptions().timeZone]}catch(_){}}
  if(!territory)return 'en-GB';
  const regional=new Intl.Locale('und-'+territory).maximize();
  return regional.language+'-'+territory;
}
function zonedFormatter(options={},zone=timeZone){return new Intl.DateTimeFormat(timeZoneLocale(zone),{timeZone:zone,...options,...(language==='cs'?{hourCycle:'h23'}:{})})}
function chartDateFormatter(zone=timeZone,withOffset=false){
  const options={timeZone:zone,day:'numeric',month:language==='cs'?'numeric':'short',
    hour:'2-digit',minute:'2-digit',hourCycle:'h23'};
  if(withOffset)options.timeZoneName='shortOffset';
  return new Intl.DateTimeFormat(language==='cs'?'cs-CZ':'en-GB',options);
}
function displayTimestamp(value,zone=timeZone){return zonedFormatter({year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',timeZoneName:'longOffset'},zone).format(new Date(value))}
function wallValue(date,zone=timeZone){
  const parts=new Intl.DateTimeFormat('en-CA-u-nu-latn',{timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'}).formatToParts(date);
  const p=Object.fromEntries(parts.map(x=>[x.type,x.value]));
  return `${p.year}-${p.month}-${p.day}T${p.hour}:${p.minute}`;
}
function zonedDate(value,zone=timeZone){
  if(!/^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(value))throw Error('rangeError');
  const nominal=Date.parse(value+'Z');if(!Number.isFinite(nominal))throw Error('rangeError');
  const offsets=new Set(),matches=new Set();
  // Sample both sides of a possible DST transition. Also handles 30/45-minute zones.
  for(const hours of [-36,-12,0,12,36]){const instant=nominal+hours*3600000;offsets.add(Date.parse(wallValue(new Date(instant),zone)+'Z')-instant)}
  for(const offset of offsets){const candidate=nominal-offset;if(wallValue(new Date(candidate),zone)===value)matches.add(candidate)}
  if(!matches.size)throw Error('dstError');
  if(matches.size>1)throw Error('dstAmbiguous');
  return new Date([...matches][0]);
}
function czechIntervalValue(iso){
  if(!iso)return '';
  const [year,month,day,time]=iso.split(/[-T]/);
  return day+'. '+month+'. '+year+' '+time.slice(0,5);
}
function parseCzechInterval(text){
  const parts=text.trim().match(/^(\d{1,2})\.\s*(\d{1,2})\.\s*(\d{4}),?\s+(\d{1,2}):(\d{2})$/);
  if(!parts)return '';
  const [,day,month,year,hour,minute]=parts;
  return year+'-'+month.padStart(2,'0')+'-'+day.padStart(2,'0')+'T'+hour.padStart(2,'0')+':'+minute;
}
function refreshIntervalFields(){
  for(const id of ['from','to']){
    const native=$('#'+id),editor=$('#'+id+'-cs'),czech=language==='cs';
    native.lang=timeZoneLocale();
    native.hidden=czech;
    native.tabIndex=czech?-1:0;
    native.setAttribute('aria-hidden',String(czech));
    native.required=!czech;
    editor.hidden=!czech;
    editor.required=czech;
    editor.value=czechIntervalValue(native.value);
    editor.setCustomValidity('');
    $('#'+id+'-picker').hidden=!czech||!native.showPicker;
  }
}
function initializeIntervalEditors(){
  for(const id of ['from','to']){
    const native=$('#'+id),editor=$('#'+id+'-cs');
    editor.addEventListener('input',()=>{
      native.value=parseCzechInterval(editor.value);
      editor.setCustomValidity(editor.value&&!native.value?'Zadej datum a čas ve tvaru DD. MM. RRRR HH:MM.':'');
      document.querySelectorAll('[data-hours]').forEach(button=>button.classList.remove('selected'));
    });
    native.addEventListener('input',()=>{
      editor.value=czechIntervalValue(native.value);
      editor.setCustomValidity('');
    });
    $('#'+id+'-picker').addEventListener('click',()=>native.showPicker());
  }
}
function localizeTimeZone(){
  if(![...$('#settings-timezone').options].some(option=>option.value===timeZone))$('#settings-timezone').add(new Option(timeZone,timeZone));
  $('#settings-timezone').value=timeZone;
  refreshIntervalFields();
  $('#settings-timezone-example').textContent=t('timeZoneExample',{example:displayTimestamp(new Date())});
}
function applyTimeZone(next,persist=true){
  if(!validTimeZone(next))throw Error('timeZoneInvalid');
  const fields=[$('#from'),$('#to')],instants=fields.map(field=>field.value?zonedDate(field.value):null);
  if(persist){try{localStorage.setItem(TIME_ZONE_KEY,next)}catch(_){throw Error('timeZoneStorage')}}
  timeZone=next;updateFormatters();updateDateBounds();
  fields.forEach((field,i)=>{if(instants[i])field.value=wallValue(instants[i])});
  applyLanguage(language,false);localizeTimeZone();
}
function initializeTimeZone(){
  initializeIntervalEditors();
  const zones=[...new Set(['UTC','Europe/Prague',...(Intl.supportedValuesOf?Intl.supportedValuesOf('timeZone'):['Europe/London','America/New_York','America/Los_Angeles','Asia/Tokyo','Asia/Kolkata','Australia/Sydney']),timeZone])];
  $('#settings-timezone').replaceChildren(...zones.map(zone=>new Option(zone,zone)));
  localizeTimeZone();
  $('#settings-timezone').addEventListener('change',()=>{$('#settings-timezone-example').textContent=t('timeZoneExample',{example:displayTimestamp(new Date(),$('#settings-timezone').value)})});
  $('#timezone-form').addEventListener('submit',event=>{
    event.preventDefault();const node=$('#settings-timezone-message');
    try{applyTimeZone($('#settings-timezone').value);node.textContent=t('timeZoneSaved')}catch(e){node.textContent=translateError(e.message);$('#settings-timezone').value=timeZone}
  });
  window.addEventListener('storage',event=>{if(event.key===TIME_ZONE_KEY){try{applyTimeZone(event.newValue||'Europe/Prague',false)}catch(e){error(e.message)}}});
}
function historyWindowStart(){
  return Math.floor(Date.now()/60000)*60000-30*86400000;
}
