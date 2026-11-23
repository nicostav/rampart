function Screen({children,label}){
  return (
    <div style={{display:"flex",flexDirection:"column",gap:10}}>
      <div style={{fontFamily:"var(--font-mono)",fontSize:11,letterSpacing:"var(--letter-mono)",textTransform:"uppercase",color:"var(--text-muted)"}}>{label}</div>
      <div style={{width:320,height:640,background:"var(--bg)",border:"1px solid var(--border-strong)",borderRadius:28,padding:"18px 16px",overflow:"hidden",display:"flex",flexDirection:"column"}}>{children}</div>
    </div>
  );
}
function MobileApp(){
  const { Button, Badge, Card, Switch } = window.NorthgridDesignSystem_b9d65c;
  const projects = [{name:"api-gateway",status:"success"},{name:"web-app",status:"warning"},{name:"worker",status:"success"}];
  const statusTone = {success:"success",warning:"warning"};
  const statusLabel = {success:"LIVE",warning:"BUILDING"};
  return (
    <div style={{display:"flex",gap:32,padding:"20px 32px",flexWrap:"wrap"}}>
      <Screen label="Home">
        <div style={{display:"flex",justifyContent:"space-between",alignItems:"center",marginBottom:16}}>
          <img src="../../assets/nodath-wordmark-white.png" style={{height:17}}/>
          <i data-lucide="bell" style={{width:18,height:18,color:"var(--text-muted)"}}></i>
        </div>
        <div style={{display:"flex",flexDirection:"column",gap:10,flex:1}}>
          {projects.map(p=>(
            <Card key={p.name}>
              <div style={{display:"flex",justifyContent:"space-between",alignItems:"center"}}>
                <span style={{color:"var(--text-strong)",fontSize:14,fontWeight:600}}>{p.name}</span>
                <Badge tone={statusTone[p.status]}>{statusLabel[p.status]}</Badge>
              </div>
            </Card>
          ))}
        </div>
        <Button variant="primary">New project</Button>
      </Screen>
      <Screen label="Project Detail">
        <div style={{display:"flex",alignItems:"center",gap:10,marginBottom:16}}>
          <i data-lucide="chevron-left" style={{width:18,height:18,color:"var(--text-muted)"}}></i>
          <div style={{color:"var(--text-strong)",fontWeight:600,fontSize:15}}>api-gateway</div>
        </div>
        <div style={{fontFamily:"var(--font-mono)",fontSize:12,color:"var(--text-muted)",marginBottom:12}}>main@a3f9c1 — 12s build</div>
        <Card title="Latest deploy" subtitle="2 minutes ago">
          <Badge tone="success">DEPLOYED</Badge>
        </Card>
        <div style={{flex:1}}></div>
        <Button variant="secondary">View logs</Button>
      </Screen>
      <Screen label="Settings">
        <div style={{color:"var(--text-strong)",fontWeight:600,fontSize:17,marginBottom:16}}>Settings</div>
        <div style={{display:"flex",flexDirection:"column",gap:16}}>
          <div style={{display:"flex",justifyContent:"space-between",alignItems:"center"}}><span style={{color:"var(--text)",fontSize:14}}>Auto-deploy on push</span><Switch checked onChange={()=>{}} /></div>
          <div style={{display:"flex",justifyContent:"space-between",alignItems:"center"}}><span style={{color:"var(--text)",fontSize:14}}>Build notifications</span><Switch checked={false} onChange={()=>{}} /></div>
          <div style={{height:1,background:"var(--border)"}}></div>
          <div style={{color:"var(--text-muted)",fontSize:13}}>Region</div>
          <div style={{color:"var(--text)",fontSize:14,fontFamily:"var(--font-mono)"}}>us-east-1</div>
        </div>
        <div style={{flex:1}}></div>
        <Button variant="ghost">Sign out</Button>
      </Screen>
    </div>
  );
}
window.MobileApp = MobileApp;
