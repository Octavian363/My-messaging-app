function calculateBitmask() {
  let bitmask = 0;
  document.querySelectorAll('.perm:checked').forEach(cb => {
    bitmask |= parseInt(cb.value);
  });
  return bitmask;
}

async function createBot() {
  const name = document.getElementById('botName').value;
  const permissions = calculateBitmask();
  const owner_phone = localStorage.getItem('user_phone') || 'admin_default';

  if (!name) return alert('Introduceți numele aplicației/botului.');

  const res = await fetch('/api/developer/bots/create', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, permissions, owner_phone })
  });
  
  const data = await res.json();
  if (data.success) {
    const inviteUrl = `${window.location.origin}/oauth2/authorize?client_id=${data.botId}&scope=bot&permissions=${permissions}`;
    document.getElementById('botResult').innerHTML = `
      <p><strong>ID Aplicație:</strong> ${data.botId}</p>
      <p><strong>Token Bot:</strong> <code>${data.token}</code></p>
      <p><strong>OAuth2 Invite URL:</strong><br><a href="${inviteUrl}" target="_blank" style="color: #38bdf8;">${inviteUrl}</a></p>
      <button onclick="resetToken(${data.botId})">Resetare Token Security</button>
    `;
  }
}

async function resetToken(botId) {
  const res = await fetch('/api/developer/bots/reset-token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ botId })
  });
  const data = await res.json();
  alert('Token-ul a fost resetat cu succes!\nNoul token: ' + data.token);
}