/**
 * Case detail page
 */
import { useParams } from 'react-router-dom';
import NoData from '../components/NoData';

export default function CaseDetailPage() {
  const { caseId } = useParams<{ caseId: string }>();

  return (
    <div>
      <h1>Case: {caseId}</h1>
      <div style={{ marginTop: '2rem' }}>
        <NoData />
      </div>
    </div>
  );
}
