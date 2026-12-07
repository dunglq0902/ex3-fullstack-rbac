if (location.protocol === 'https:') {
  await import('./app.js');
  document.getElementById('login-form').hidden = false;
} else {
  document.getElementById('https-required').hidden = false;
}
