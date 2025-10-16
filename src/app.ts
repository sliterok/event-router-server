import express from 'express'

const app = express();

app.get('/subscribe', (req, res) => {

})

app.post('/publish', (req, res) => {

})

if (import.meta.env.PROD)
    app.listen(3000);

export const viteNodeApp = app;