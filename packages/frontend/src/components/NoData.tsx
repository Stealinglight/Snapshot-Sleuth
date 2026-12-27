/**
 * Notice for pages whose data source does not exist yet
 *
 * There is no API. Zeros or empty lists would read as "nothing was found".
 */
export default function NoData() {
  return (
    <p role="alert">
      This page is not connected to any case data yet. It says nothing about whether cases or
      findings exist. The results of a case are in the evidence bucket, under cases/&lt;case ID&gt;/.
    </p>
  );
}
