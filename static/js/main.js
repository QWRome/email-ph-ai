/* Main JavaScript for Email Forensics AI */
document.addEventListener('DOMContentLoaded',()=>{
    initTheme();
    initSidebar();
    initTabs();
    initForms();
});

function initTheme(){
    const btn=document.getElementById('themeToggle');
    if(!btn)return;
    const saved=localStorage.getItem('theme')||'dark';
    document.documentElement.setAttribute('data-theme',saved);
    btn.querySelector('i').className=saved==='dark'?'fas fa-moon':'fas fa-sun';
    btn.addEventListener('click',()=>{
        const cur=document.documentElement.getAttribute('data-theme');
        const next=cur==='dark'?'light':'dark';
        document.documentElement.setAttribute('data-theme',next);
        localStorage.setItem('theme',next);
        btn.querySelector('i').className=next==='dark'?'fas fa-moon':'fas fa-sun';
    });
}

function initSidebar(){
    const btn=document.getElementById('sidebarToggle');
    const sb=document.getElementById('sidebar');
    if(!btn||!sb)return;
    btn.addEventListener('click',()=>sb.classList.toggle('open'));
    document.addEventListener('click',e=>{
        if(window.innerWidth<=768&&sb.classList.contains('open')&&!sb.contains(e.target))
            sb.classList.remove('open');
    });
}

function initTabs(){
    document.querySelectorAll('.tab-btn').forEach(btn=>{
        btn.addEventListener('click',()=>{
            const container=btn.closest('.tab-container');
            if(!container)return;
            container.querySelectorAll('.tab-btn').forEach(b=>b.classList.remove('active'));
            container.querySelectorAll('.tab-content').forEach(c=>c.classList.remove('active'));
            btn.classList.add('active');
            const target=container.querySelector('#'+btn.getAttribute('data-tab'));
            if(target)target.classList.add('active');
        });
    });
}

function initForms(){
    const overlay=document.getElementById('loadingOverlay');
    const loadText=document.getElementById('loadingText');
    const msgs=['Acquiring evidence...','Computing hashes...','Extracting features...','Running classifier...','Analyzing IOCs...','Generating report...'];

    document.querySelectorAll('#uploadForm,#textForm,#headersForm,#quickForm').forEach(form=>{
        form.addEventListener('submit',()=>{
            if(overlay){
                overlay.classList.add('active');
                let i=0;
                setInterval(()=>{if(loadText&&i<msgs.length){loadText.textContent=msgs[i];i++}},1200);
            }
        });
    });
}