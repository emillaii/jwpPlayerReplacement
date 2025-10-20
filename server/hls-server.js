const path = require('path');
const express = require('express');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 8082;
const hlsRoot = path.resolve(__dirname, '../samples/hls');

const corsOptions = {
	origin: '*',
	methods: ['GET', 'HEAD', 'OPTIONS'],
	allowedHeaders: ['Range', 'Origin', 'Accept', 'Content-Type'],
	exposedHeaders: ['Content-Length', 'Content-Range']
};

app.options('*', cors(corsOptions));
app.use(cors(corsOptions));
app.use((req, res, next) => {
	res.setHeader('Access-Control-Allow-Origin', '*');
	res.setHeader('Access-Control-Allow-Methods', 'GET,HEAD,OPTIONS');
	res.setHeader('Access-Control-Allow-Headers', 'Range, Origin, Accept, Content-Type');
	res.setHeader('Access-Control-Expose-Headers', 'Content-Length, Content-Range');
	next();
});

app.use(express.static(hlsRoot));

app.listen(PORT, () => {
	console.log(`Serving HLS content from ${hlsRoot} on http://127.0.0.1:${PORT}`);
});
