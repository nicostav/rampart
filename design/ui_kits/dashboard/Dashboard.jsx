function Dashboard(){
  const { Button, Badge, Card, Tabs, Toast } = window.NorthgridDesignSystem_b9d65c;
  const [tab, setTab] = React.useState("Deployments");
  const [deploying, setDeploying] = React.useState(false);
  const [toast, setToast] = React.useState(null);
  const nav = [{icon:"layout-grid",label:"Overview"},{icon:"rocket",label:"Deployments"},{icon:"terminal",label:"Logs"},{icon:"database",label:"Storage"},{icon:"settings",label:"Settings"}];
  const builds = [
    {id:"#1042",branch:"main@a3f9c1",status:"success",time:"12s"},
    {id:"#1041",branch:"feat/edge-cache@9b2e0d",status:"warning",time:"—"},
    {id:"#1040",branch:"main@71cf88",status:"success",time:"9s"},
    {id:"#1039",branch:"fix/auth-redirect@0f4a21",status:"error",time:"—"},
  ];
  const statusTone = {success:"success",warning:"warning",error:"error"};
  const statusLabel = {success:"DEPLOYED",warning:"BUILDING",error:"FAILED"};
  React.useEffect(()=>{ window.lucide && window.lucide.createIcons(); },[tab]);
  const runDeploy = () => {
    setDeploying(true);
    setTimeout(()=>{ setDeploying(false); setToast("Deployment live at nodath.app"); setTimeout(()=>setToast(null),3000); }, 1200);
  };
  return (
    <div style={{display:"flex",height:"760px"}}>
      <aside style={{width:220,borderRight:"1px solid var(--border)",padding:"20px 14px",display:"flex",flexDirection:"column",gap:2}}>
        <img src="../../assets/nodath-wordmark-white.png" style={{height:16,padding:"0 10px 20px"}}/>
        {nav.map(n=>(
          <div key={n.label} onClick={()=>setTab(n.label)} style={{display:"flex",alignItems:"center",gap:10,padding:"9px 10px",borderRadius:"var(--radius-sm)",cursor:"pointer",background:tab===n.label?"var(--bg-elev-2)":"transparent",color:tab===n.label?"var(--text-strong)":"var(--text-muted)",fontSize:14}}>
            <i data-lucide={n.icon} style={{width:16,height:16}}></i>{n.label}
          </div>
        ))}
      </aside>
      <main style={{flex:1,padding:"24px 32px",overflow:"auto"}}>
        <div style={{display:"flex",justifyContent:"space-between",alignItems:"center",marginBottom:20}}>
          <h2 style={{margin:0,color:"var(--text-strong)",fontSize:22,fontWeight:600}}>{tab}</h2>
          <Button variant="primary" onClick={runDeploy} disabled={deploying}>{deploying?"Deploying…":"Deploy"}</Button>
        </div>
        {toast && <div style={{marginBottom:16}}><Toast tone="success">{toast}</Toast></div>}
        <Tabs items={["Production","Preview","All"]} active="Production" onChange={()=>{}} />
        <div style={{marginTop:16,display:"flex",flexDirection:"column",gap:10}}>
          {builds.map(b=>(
            <Card key={b.id}>
              <div style={{display:"flex",justifyContent:"space-between",alignItems:"center"}}>
                <div>
                  <div style={{color:"var(--text-strong)",fontSize:14,fontWeight:600,marginBottom:4}}>{b.id}</div>
                  <div style={{color:"var(--text-muted)",fontFamily:"var(--font-mono)",fontSize:12}}>{b.branch}</div>
                </div>
                <div style={{display:"flex",alignItems:"center",gap:16}}>
                  <span style={{color:"var(--text-muted)",fontFamily:"var(--font-mono)",fontSize:12}}>{b.time}</span>
                  <Badge tone={statusTone[b.status]}>{statusLabel[b.status]}</Badge>
                </div>
              </div>
            </Card>
          ))}
        </div>
      </main>
    </div>
  );
}
window.Dashboard = Dashboard;
