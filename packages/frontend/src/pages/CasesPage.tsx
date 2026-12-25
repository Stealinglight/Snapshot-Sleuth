/**
 * Cases list page
 */
import NoData from '../components/NoData';

export default function CasesPage() {
  return (
    <div>
      <h1>Forensic Cases</h1>
      <div style={{ marginTop: '2rem' }}>
        <NoData />
      </div>
    </div>
  );
}
