/* connect.js — LocalStack / AWS toggle, show-hide secret, Test connection before saving. */
(function () {
  const form = $('#connect-form'), ep = $('#endpoint-box'), secret = $('[name=aws_secret_key]'), res = $('#test-result');
  const mode = () => form.querySelector('[name=mode]:checked').value;

  function sync() {
    const local = mode() === 'localstack';
    ep.hidden = !local; $('#aws-warning').hidden = local;
    $$('.mode-opt').forEach((l) => l.style.boxShadow = l.querySelector('input').checked ? '5px 5px 0 var(--mark)' : 'none');
    if (local && !$('[name=aws_access_key]').value) { $('[name=aws_access_key]').value = 'test'; secret.value = 'test'; }
    if (!local && $('[name=aws_access_key]').value === 'test') { $('[name=aws_access_key]').value = ''; secret.value = ''; }
  }
  $$('[name=mode]').forEach((r) => r.addEventListener('change', sync)); sync();

  $('#show-secret').addEventListener('click', (e) => {
    const show = secret.type === 'password'; secret.type = show ? 'text' : 'password';
    e.target.textContent = show ? 'Hide' : 'Show'; e.target.setAttribute('aria-pressed', String(show));
  });

  $('#test-btn').addEventListener('click', async (e) => {
    const b = e.target; b.disabled = true; b.textContent = 'Testing…'; res.hidden = false; res.className = 'flash'; res.textContent = 'Contacting the endpoint…';
    const fd = new FormData(form);
    try {
      const d = await api('/api/connect/test', { method: 'POST', body: { mode: fd.get('mode'), aws_access_key: fd.get('aws_access_key'), aws_secret_key: fd.get('aws_secret_key'), region: fd.get('region'), endpoint_url: fd.get('endpoint_url') } });
      res.className = 'flash success'; res.textContent = d.message;
    } catch (err) { res.className = 'flash danger'; res.textContent = err.message; }
    finally { b.disabled = false; b.textContent = 'Test connection'; }
  });
  $$('.flash button').forEach((b) => b.addEventListener('click', () => b.parentElement.remove()));
})();
