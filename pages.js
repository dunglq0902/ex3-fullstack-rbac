if (location.protocol === 'https:') {
  document.getElementById('login-form').hidden = false;
  await import('./app.js');
} else {
  document.getElementById('https-required').hidden = false;
}
