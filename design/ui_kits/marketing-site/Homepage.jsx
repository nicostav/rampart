function Homepage(){
  const { Button, Badge, Card } = window.NorthgridDesignSystem_b9d65c;
  const nav = ["Product","Pricing","Docs","Changelog"];
  const features = [
    {icon:"zap",title:"Deploy in seconds",body:"Push to main, get a build. No pipeline to configure."},
    {icon:"terminal",title:"CLI-first",body:"Everything in the dashboard has a CLI equivalent."},
    {icon:"git-branch",title:"Preview branches",body:"Every PR gets its own isolated environment."},
    {icon:"activity",title:"Realtime logs",body:"Stream build and runtime logs as they happen."},
  ];
  return (
    <div>
      <header style={{display:"flex",alignItems:"center",justifyContent:"space-between",padding:"20px 48px",borderBottom:"1px solid var(--border)"}}>
        <img src="../../assets/nodath-wordmark-white.png" style={{height:22}}/>
        <nav style={{display:"flex",gap:28}}>{nav.map(n=><a key={n} href="#" style={{fontSize:14,color:"var(--text-light)"}}>{n}</a>)}</nav>
        <div style={{display:"flex",gap:10}}><Button variant="ghost" size="sm">Sign in</Button><Button variant="primary" size="sm">Deploy</Button></div>
      </header>
      <section style={{padding:"96px 48px 64px",textAlign:"center"}}>
        <div style={{display:"inline-flex",marginBottom:20}}><Badge tone="brand">NOW IN BETA</Badge></div>
        <h1 style={{fontSize:56,lineHeight:1.05,color:"var(--text-strong)",margin:"0 0 20px",fontWeight:700,letterSpacing:"-0.02em"}}>Infrastructure that<br/>gets out of your way</h1>
        <p style={{fontSize:18,color:"var(--text-light)",maxWidth:520,margin:"0 auto 32px"}}>Deploy, observe, and scale your app without touching a YAML file.</p>
        <div style={{display:"flex",gap:12,justifyContent:"center"}}><Button variant="primary" size="lg">Start deploying</Button><Button variant="secondary" size="lg">View docs</Button></div>
      </section>
      <section style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:20,padding:"0 48px 96px",maxWidth:1180,margin:"0 auto"}}>
        {features.map(f=>(
          <Card key={f.title}>
            <i data-lucide={f.icon} style={{color:"var(--brand)",width:20,height:20,marginBottom:12,display:"block"}}></i>
            <h4 style={{margin:"0 0 6px",color:"var(--text-strong)",fontSize:15,fontWeight:600}}>{f.title}</h4>
            <p style={{margin:0,color:"var(--text-muted)",fontSize:13,lineHeight:1.5}}>{f.body}</p>
          </Card>
        ))}
      </section>
      <footer style={{borderTop:"1px solid var(--border)",padding:"32px 48px",display:"flex",justifyContent:"space-between",color:"var(--text-muted)",fontSize:13,fontFamily:"var(--font-mono)"}}>
        <span>© NODATH</span>
        <div style={{display:"flex",gap:20}}><a href="#">DOCS</a><a href="#">STATUS</a><a href="#">GITHUB</a></div>
      </footer>
    </div>
  );
}
window.Homepage = Homepage;
