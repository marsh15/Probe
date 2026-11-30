(function(){
var d=document,r=d.documentElement;r.classList.add("js");
function $(s,c){return Array.prototype.slice.call((c||d).querySelectorAll(s));}
var mq=window.matchMedia?matchMedia("(prefers-color-scheme: dark)"):null;
function isDark(){var t=r.getAttribute("data-theme");return t?t==="dark":!!(mq&&mq.matches);}
var t=d.getElementById("theme");
function label(){if(t){var dark=isDark();t.textContent=dark?"Light theme":"Dark theme";t.setAttribute("aria-pressed",String(dark));}}
try{var saved=localStorage.getItem("probe-theme");if(saved==="dark"||saved==="light"){r.setAttribute("data-theme",saved);}}catch(e){}
if(t){label();t.addEventListener("click",function(){var next=isDark()?"light":"dark";r.setAttribute("data-theme",next);
try{localStorage.setItem("probe-theme",next);}catch(e){}label();});}
if(mq&&mq.addEventListener){mq.addEventListener("change",label);}
$("button.copy").forEach(function(b){var timer;b.addEventListener("click",function(){
var s=b.getAttribute("data-copy")||"";
function done(ok){b.textContent=ok?"Copied":"Copy failed";b.setAttribute("data-state",ok?"done":"failed");
clearTimeout(timer);timer=setTimeout(function(){b.textContent="Copy";b.removeAttribute("data-state");},1600);}
if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(s).then(function(){done(true);},function(){done(false);});}
else{done(false);}});});
var rows=$("#checks-table tbody tr"),q=d.getElementById("check-q"),st=d.getElementById("check-status"),
count=d.getElementById("check-count"),empty=d.getElementById("check-empty");
function filter(){var text=(q&&q.value||"").trim().toLowerCase(),s=st&&st.value||"",n=0;
rows.forEach(function(row){var ok=(!s||row.getAttribute("data-status")===s)&&(!text||row.textContent.toLowerCase().indexOf(text)>=0);
row.hidden=!ok;if(ok){n++;}});
if(count){count.textContent=n===rows.length?rows.length+" checks":"Showing "+n+" of "+rows.length;}
if(empty){empty.hidden=n>0;}}
if(q){q.addEventListener("input",filter);}if(st){st.addEventListener("change",filter);}
if(rows.length){filter();}
var all=d.getElementById("expand-all"),items=$("details.finding");
function sync(){if(!all){return;}var open=items.length>0&&items.every(function(x){return x.open;});
all.setAttribute("aria-pressed",String(open));all.textContent=open?"Collapse all":"Expand all";}
if(all){all.addEventListener("click",function(){var open=all.getAttribute("aria-pressed")!=="true";
items.forEach(function(x){x.open=open;});sync();});}
items.forEach(function(x){x.addEventListener("toggle",sync);});
if(location.hash){var target=d.getElementById(location.hash.slice(1));if(target&&target.tagName==="DETAILS"){target.open=true;}}
var links=$(".rail a"),secs=links.map(function(a){return d.getElementById(a.getAttribute("href").slice(1));});
function mark(id){links.forEach(function(a){if(a.getAttribute("href")==="#"+id){a.setAttribute("aria-current","true");
if(a.scrollIntoView&&a.parentNode.parentNode.scrollWidth>a.parentNode.parentNode.clientWidth){a.parentNode.parentNode.parentNode.scrollLeft=a.offsetLeft-24;}}
else{a.removeAttribute("aria-current");}});}
function onScroll(){var y=window.scrollY+window.innerHeight*0.3,cur=secs[0];
secs.forEach(function(s){if(s&&s.offsetTop<=y){cur=s;}});
if(window.innerHeight+window.scrollY>=d.documentElement.scrollHeight-4){cur=secs[secs.length-1];}
if(cur){mark(cur.id);}}
var ticking=false;addEventListener("scroll",function(){if(!ticking){ticking=true;requestAnimationFrame(function(){ticking=false;onScroll();});}},{passive:true});
onScroll();
addEventListener("beforeprint",function(){$("details").forEach(function(x){x.open=true;});});
})();
