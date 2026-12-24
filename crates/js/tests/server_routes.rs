//! The routes of a web server are read however the server was made or imported.

use craft_anything_js::{Limits, analyze};

fn routes(src: &str) -> Vec<String> {
    let facts = analyze("server.js", src, &Limits::default()).facts;
    facts.routes.iter().map(|r| format!("{} {}", r.method.as_deref().unwrap_or("any"), r.path)).collect()
}

#[test]
fn a_server_made_or_imported_in_the_file_has_its_routes() {
    for made in [
        "const express = require('express');\nconst app = express();",
        "const app = require('express')();",
        "import express from 'express';\nconst app = express();",
        "const express_1 = __importDefault(require('express'));\nconst app = (0, express_1.default)();",
        "import { createApp } from './make';\nconst app = createApp();",
        "const app = createApp();",
        "const app = require('./app');",
        "import app from './app.js';",
        "const app = new Hono();",
    ] {
        let src = format!("{made}\napp.get('/notes', list);\napp.post('/notes', add);\napp.use('/files', files);");
        assert_eq!(routes(&src), ["GET /notes", "POST /notes", "any /files"], "{made}");
    }
    for made in [
        "const notes = require('express').Router();",
        "import { Router } from 'express';\nconst notes = Router();",
        "const notes = require('fastify')({ logger: true });",
        "const notes = require('@koa/router')();",
    ] {
        assert_eq!(routes(&format!("{made}\nnotes.get('/notes', list);")), ["GET /notes"], "a router of any name: {made}");
    }
    assert_eq!(routes("class Site { start() { this.app.get('/notes', list); } }"), ["GET /notes"]);
    assert_eq!(routes("const routes = require('./routes');\nroutes.get('/notes', list);\nroutes.route('/files').get(files);"), ["GET /notes", "any /files"]);
}

#[test]
fn calls_to_a_service_and_settings_are_no_routes() {
    for src in [
        "const app = require('axios').create();\napp.get('/notes');",
        "import { useApi } from './hooks';\nconst api = useApi();\napi.post('/notes', note);",
        "const notes = createClient();\nnotes.get('/notes');",
        "const app = require('express')();\napp.get('title');\napp.get('/title');",
        "const site = require('express')();\nsite.locals.cache.put('/notes', list);",
        "const site = require('express')();\nconst cache = site.get('cache');\ncache.put('/notes', list);",
        "import server from 'ky';\nserver.get('/notes');\nserver.post('/notes', { json: note });",
        "const server = require('got').extend(options);\nserver.post('/notes', { json: note });",
    ] {
        assert!(routes(src).is_empty(), "{src}");
    }
    let client = analyze("client.js", "const app = require('axios').create();\napp.get('/notes');", &Limits::default()).facts;
    assert_eq!(client.endpoints.iter().map(|e| (e.method.as_deref(), e.url.as_str())).collect::<Vec<_>>(), [(Some("GET"), "/notes")]);
}
