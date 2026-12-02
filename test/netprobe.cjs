fetch('https://example.com')
  .then(response => console.log('OK', response.status))
  .catch(error => console.log('ERR', error.code || error.message))
