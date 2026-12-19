import TabNav, { TabPanel } from '../../components/TabNav';

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="pg-dashlayout">
      <h1>Dashboard</h1>
      <TabNav />
      <TabPanel>{children}</TabPanel>
    </div>
  );
}
