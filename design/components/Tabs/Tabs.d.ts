/**
 * @startingPoint section="Navigation" subtitle="Underline tabs, chartreuse active indicator" viewport="500x60"
 */
export interface TabsProps { items: string[]; active?: string; onChange?: (item: string) => void; }
export declare function Tabs(props: TabsProps): JSX.Element;
