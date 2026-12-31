const form = document.getElementById('login');
const password = document.getElementById('password');
const submit = document.getElementById('submit');
const message = document.getElementById('message');

form.addEventListener('submit', async event => {
  event.preventDefault();
  submit.disabled = true;
  message.textContent = '';
  try {
    const response = await fetch('/api/login', {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({password: password.value}),
      signal: AbortSignal.timeout(15000),
    });
    if (response.ok) return location.replace('/');
    message.textContent = (await response.json()).error;
  } catch {
    message.textContent = 'Fick inget svar från Ingress Atlas.';
  }
  submit.disabled = false;
  password.select();
});
