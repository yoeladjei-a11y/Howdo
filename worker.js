/**
 * PROJECT 1: Cloudflare Wildlife Script & Image-Prompt Generator
 * Worker Name: wildlife-studio
 * Required Bindings:
 *   - DB (D1 Database: wildlife-db)
 *   - AI (Workers AI)
 * Required Secrets:
 *   - APP_PASSWORD (Your chosen private login password)
 *   - SESSION_SECRET (A long random string for cookie signing)
 */

const MODEL_ID = "@cf/meta/llama-3.3-70b-instruct-fp8-fast";
const SESSION_COOKIE = "ws_session";
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 days
const RATE_LIMIT_MAX_PER_HOUR = 30;

const ROMAN_HOST_CANON =
  "A Roman naturalist scholar in his late 40s with weathered olive skin, short salt-and-pepper hair, trimmed beard, wearing a draped terracotta-and-cream linen toga over a dark wool tunic, holding a leather-bound wax tablet and bronze stylus.";

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();

    try {
      // Serve the single-page web application
      if (path === "/" && method === "GET") {
        return new Response(getFrontendHTML(), {
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      }

      // Public auth endpoints
      if (path === "/api/auth/login" && method === "POST") {
        return await handleLogin(request, env);
      }
      if (path === "/api/auth/logout" && method === "POST") {
        return await handleLogout(request, env);
      }
      if (path === "/api/auth/check" && method === "GET") {
        const ok = await isAuthenticated(request, env);
        return json({ authenticated: ok });
      }

      // Protect all remaining /api/* routes
      if (path.startsWith("/api/")) {
        const ok = await isAuthenticated(request, env);
        if (!ok) return json({ error: "Unauthorized. Please log in." }, 401);

        if (path === "/api/stories" && method === "GET") {
          return await handleListStories(url, env);
        }
        if (path === "/api/stories/check-duplicate" && method === "POST") {
          return await handleCheckDuplicate(request, env);
        }
        if (path === "/api/research" && method === "POST") {
          return await handleResearch(request);
        }
        if (path === "/api/stories/generate-script" && method === "POST") {
          const allowed = await checkRateLimit(env, "gen");
          if (!allowed) return json({ error: "Rate limit exceeded. Try again later." }, 429);
          return await handleGenerateScript(request, env);
        }

        const storyMatch = path.match(/^\/api\/stories\/([^/]+)$/);
        if (storyMatch) {
          const id = storyMatch[1];
          if (method === "GET") return await handleGetStory(id, env);
          if (method === "PUT") return await handleUpdateStory(id, request, env);
          if (method === "DELETE") return await handleDeleteStory(id, env);
        }
        const promptMatch = path.match(/^\/api\/stories\/([^/]+)\/generate-prompts$/);
        if (promptMatch && method === "POST") {
          const allowed = await checkRateLimit(env, "gen");
          if (!allowed) return json({ error: "Rate limit exceeded. Try again later." }, 429);
          return await handleGeneratePrompts(promptMatch[1], env);
        }

        const sceneRegenMatch = path.match(/^\/api\/stories\/([^/]+)\/scenes\/([^/]+)\/regenerate$/);
        if (sceneRegenMatch && method === "POST") {
          const allowed = await checkRateLimit(env, "gen");
          if (!allowed) return json({ error: "Rate limit exceeded. Try again later." }, 429);
          return await handleRegenerateScene(sceneRegenMatch[1], sceneRegenMatch[2], request, env);
        }

        return json({ error: "API route not found." }, 404);
      }

      return new Response("Not Found", { status: 404 });
    } catch (err) {
      return json({ error: err?.message || "Internal server error" }, 500);
    }
  },
};

/* ---------------- AUTHENTICATION HELPERS ---------------- */

async function sha256Hex(input) {
  const data = new TextEncoder().encode(input);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function parseCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  const parts = cookieHeader.split(";");
  for (const part of parts) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return decodeURIComponent(v.join("="));
  }
  return null;
}

async function handleLogin(request, env) {
  if (!env.APP_PASSWORD || !env.SESSION_SECRET) {
    return json({ error: "Server secrets APP_PASSWORD / SESSION_SECRET are not configured." }, 500);
  }
  const body = await request.json().catch(() => ({}));
  const password = String(body.password || "");
  if (!password) return json({ error: "Password is required." }, 400);

  const inputHash = await sha256Hex(password + ":" + env.SESSION_SECRET);
  const expectedHash = await sha256Hex(env.APP_PASSWORD + ":" + env.SESSION_SECRET);

  if (!constantTimeEqual(inputHash, expectedHash)) {
    return json({ error: "Incorrect password." }, 401);
  }

  const rawToken = crypto.randomUUID() + "-" + crypto.randomUUID();
  const tokenHash = await sha256Hex(rawToken + ":" + env.SESSION_SECRET);
  const now = Date.now();
  const expiresAt = now + SESSION_TTL_MS;

  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, created_at, expires_at) VALUES (?, ?, ?)"
  ).bind(tokenHash, now, expiresAt).run();

  return new Response(JSON.stringify({ authenticated: true }), {
    status: 200,
    headers: {
      "Content-Type": "application/json",
      "Set-Cookie": `${SESSION_COOKIE}=${encodeURIComponent(rawToken)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
    },
  });
}
async function handleLogout(request, env) {
  const token = parseCookie(request.headers.get("Cookie"), SESSION_COOKIE);
  if (token && env.SESSION_SECRET) {
    const tokenHash = await sha256Hex(token + ":" + env.SESSION_SECRET);
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
  }
  return new Response(JSON.stringify({ authenticated: false }), {
    status: 200,
    headers: {
      "Content-Type": "application/json",
      "Set-Cookie": `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`,
    },
  });
}

async function isAuthenticated(request, env) {
  const token = parseCookie(request.headers.get("Cookie"), SESSION_COOKIE);
  if (!token || !env.SESSION_SECRET) return false;
  const tokenHash = await sha256Hex(token + ":" + env.SESSION_SECRET);
  const row = await env.DB.prepare(
    "SELECT expires_at FROM sessions WHERE token_hash = ?"
  ).bind(tokenHash).first();
  if (!row) return false;
  if (Date.now() > row.expires_at) {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
    return false;
  }
  return true;
}

async function checkRateLimit(env, key) {
  const now = Date.now();
  const windowMs = 60 * 60 * 1000;
  const row = await env.DB.prepare("SELECT count, window_start FROM rate_limits WHERE key = ?").bind(key).first();
  if (!row || now - row.window_start > windowMs) {
    await env.DB.prepare(
      "INSERT OR REPLACE INTO rate_limits (key, count, window_start) VALUES (?, 1, ?)"
    ).bind(key, now).run();
    return true;
  }
  if (row.count >= RATE_LIMIT_MAX_PER_HOUR) return false;
  await env.DB.prepare("UPDATE rate_limits SET count = count + 1 WHERE key = ?").bind(key).run();
  return true;
}

/* ---------------- RESEARCH (FREE, NO API KEY) ---------------- */

async function fetchWildlifeResearch(topic) {
  const sources = [];
  const warnings = [];

  // 1. Wikipedia REST Summary (free, no key)
  try {
    const wikiUrl = `https://en.wikipedia.org/api/rest_v1/page/summary/${encodeURIComponent(topic.trim().replace(/\s+/g, "_"))}`;
    const res = await fetch(wikiUrl, { headers: { "User-Agent": "WildlifeStudioProject1/1.0" } });
    if (res.ok) {
      const data = await res.json();
      if (data.extract && data.content_urls?.desktop?.page) {
        sources.push({
          title: data.title || topic,
          url: data.content_urls.desktop.page,
          publisher: "Wikipedia",
          source_type: "encyclopedia",
          snippet: data.extract.slice(0, 500),
        });
      }
    } else {
      warnings.push("Wikipedia summary not found for exact title; verify species name.");
    }
  } catch (e) {
    warnings.push("Wikipedia lookup failed: " + e.message);
  }

  // 2. Crossref Peer-Reviewed Academic Search (free, no key)
  try {
    const crUrl = `https://api.crossref.org/works?query=${encodeURIComponent(topic + " wildlife behavior biology")}&rows=3&select=title,URL,publisher,published-print`;
    const res = await fetch(crUrl, { headers: { "User-Agent": "WildlifeStudioProject1/1.0" } });
    if (res.ok) {
      const data = await res.json();
      const items = data?.message?.items || [];
      for (const item of items) {
        const title = Array.isArray(item.title) ? item.title[0] : item.title;
        if (title && item.URL) {
          sources.push({
            title: String(title).slice(0, 220),
            url: item.URL,
            publisher: item.publisher || "Academic Journal (Crossref)",
            source_type: "scientific_publication",
            snippet: "Peer-reviewed reference retrieved via Crossref metadata. Open link to inspect full paper before publishing.",
          });
        }
      }
    } else {
      warnings.push("Crossref academic API returned status " + res.status);
    }
  } catch (e) {
    warnings.push("Crossref lookup failed: " + e.message);
  }

  return { sources, warnings };
}
async function handleResearch(request) {
  const { topic } = await request.json().catch(() => ({}));
  if (!topic || !topic.trim()) return json({ error: "Topic is required." }, 400);
  const result = await fetchWildlifeResearch(topic.trim());
  return json(result);
}

/* ---------------- STORY CRUD & DUPLICATE CHECK ---------------- */

function normalizeTopic(t) {
  return String(t || "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}

async function handleCheckDuplicate(request, env) {
  const { topic } = await request.json().catch(() => ({}));
  const norm = normalizeTopic(topic);
  if (!norm) return json({ duplicate: false, matches: [] });
  const { results } = await env.DB.prepare(
    "SELECT id, title, topic, created_at FROM stories WHERE normalized_topic LIKE ? LIMIT 5"
  ).bind(`%${norm}%`).all();
  return json({ duplicate: results.length > 0, matches: results });
}

async function handleListStories(url, env) {
  const q = (url.searchParams.get("q") || "").trim().toLowerCase();
  let results;
  if (q) {
    const res = await env.DB.prepare(
      "SELECT id, topic, title, duration, scene_count, style, status, created_at, updated_at FROM stories WHERE lower(title) LIKE ? OR lower(topic) LIKE ? ORDER BY updated_at DESC LIMIT 100"
    ).bind(`%${q}%`, `%${q}%`).all();
    results = res.results;
  } else {
    const res = await env.DB.prepare(
      "SELECT id, topic, title, duration, scene_count, style, status, created_at, updated_at FROM stories ORDER BY updated_at DESC LIMIT 100"
    ).all();
    results = res.results;
  }
  return json({ stories: results });
}

async function handleGetStory(id, env) {
  const story = await env.DB.prepare("SELECT * FROM stories WHERE id = ?").bind(id).first();
  if (!story) return json({ error: "Story not found." }, 404);
  const scenes = await env.DB.prepare(
    "SELECT * FROM scenes WHERE story_id = ? ORDER BY scene_number ASC"
  ).bind(id).all();
  const sources = await env.DB.prepare(
    "SELECT * FROM sources WHERE story_id = ? ORDER BY created_at ASC"
  ).bind(id).all();
  return json({ story, scenes: scenes.results, sources: sources.results });
}

async function handleUpdateStory(id, request, env) {
  const body = await request.json().catch(() => ({}));
  const now = Date.now();
  await env.DB.prepare(
    "UPDATE stories SET title = COALESCE(?, title), script_full = COALESCE(?, script_full), animal_profile = COALESCE(?, animal_profile), updated_at = ? WHERE id = ?"
  ).bind(body.title ?? null, body.script_full ?? null, body.animal_profile ?? null, now, id).run();

  if (Array.isArray(body.scenes)) {
    for (const s of body.scenes) {
      await env.DB.prepare(
        "UPDATE scenes SET heading = ?, narration = ?, visual_direction = ?, image_prompt = ?, updated_at = ? WHERE id = ? AND story_id = ?"
      ).bind(s.heading || "", s.narration || "", s.visual_direction || "", s.image_prompt || "", now, s.id, id).run();
    }
  }
  return await handleGetStory(id, env);
}

async function handleDeleteStory(id, env) {
  await env.DB.prepare("DELETE FROM scenes WHERE story_id = ?").bind(id).run();
  await env.DB.prepare("DELETE FROM sources WHERE story_id = ?").bind(id).run();
  await env.DB.prepare("DELETE FROM stories WHERE id = ?").bind(id).run();
  return json({ deleted: true });
}

/* ---------------- AI GENERATION ---------------- */

async function callWorkersAI(env, systemPrompt, userPrompt, maxTokens = 3000) {
  const response = await env.AI.run(MODEL_ID, {
    messages: [
      { role: "system", content: systemPrompt },
      { role: "user", content: userPrompt },
    ],
    max_tokens: maxTokens,
    temperature: 0.55,
  });
  return response?.response || "";
}
function extractJSON(text) {
  const cleaned = text.replace(/```json\s*/gi, "").replace(/```\s*/g, "").trim();
  const start = cleaned.indexOf("{");
  const end = cleaned.lastIndexOf("}");
  if (start === -1 || end === -1) throw new Error("AI did not return valid JSON. Please try again.");
  return JSON.parse(cleaned.slice(start, end + 1));
}

async function handleGenerateScript(request, env) {
  const body = await request.json().catch(() => ({}));
  const topic = String(body.topic || "").trim();
  const duration = String(body.duration || "3 minutes").trim();
  const sceneCount = Math.min(Math.max(parseInt(body.sceneCount || 6, 10), 2), 14);
  const style = String(body.style || "Wonder & Discovery").trim();
  const audience = String(body.audience || "General audience").trim();
  const extraInstructions = String(body.extraInstructions || "").trim();

  if (!topic) return json({ error: "Please enter an animal or wildlife topic." }, 400);

  // Pull real research first
  const research = await fetchWildlifeResearch(topic);
  const researchContext = research.sources.length
    ? research.sources.map((s, i) => `[${i + 1}] ${s.title} (${s.publisher}): ${s.snippet}`).join("\n")
    : "No external sources retrieved automatically. Mark factual claims as needing human verification.";

  const systemPrompt = `You are a master wildlife documentary writer, biologist, and storyteller.
You write OUTPUT A: a complete, entertaining, scientifically accurate wildlife video script hosted by a Roman naturalist scholar.
STRICT RULES:
1. Never invent animal facts, fake studies, or exaggerate abilities.
2. Distinguish confirmed scientific discoveries from ongoing hypotheses.
3. Avoid disgusting or disturbing content. Avoid cliché, overused animal facts.
4. Explain the scientific "why" behind surprising behaviors in simple, spoken-aloud language.
5. Make the Roman naturalist host feel alive, curious, and observant—never stiff or textbook-like.
6. Return ONLY valid JSON matching this exact schema:
{
  "title": "Compelling episode title",
  "animal_profile": "Exact consistent visual description of the species (colors, size, markings, anatomy)",
  "verification_notes": "List specific claims the human editor should verify against original papers",
  "scenes": [
    {
      "scene_number": 1,
      "heading": "Opening Hook",
      "narration": "Spoken script by the Roman naturalist host",
      "visual_direction": "Brief visual action matching the narration",
      "needs_verification": true
    }
  ]
}`;

  const userPrompt = `Topic: ${topic}
Video Duration: ${duration}
Exact Number of Scenes: ${sceneCount}
Storytelling Style: ${style}
Target Audience: ${audience}
Additional Instructions: ${extraInstructions || "None"}

Retrieved Reference Notes:
${researchContext}

Generate the complete ${sceneCount}-scene JSON script now.`;

  const raw = await callWorkersAI(env, systemPrompt, userPrompt, 3500);
  const parsed = extractJSON(raw);

  const storyId = crypto.randomUUID();
  const now = Date.now();
  const scenesArr = Array.isArray(parsed.scenes) ? parsed.scenes : [];
  const scriptFull = scenesArr
    .map((s) => `SCENE ${s.scene_number}: ${s.heading}\n${s.narration}\n[Visual: ${s.visual_direction}]`)
    .join("\n\n");
  await env.DB.prepare(
    `INSERT INTO stories (id, topic, normalized_topic, title, duration, scene_count, style, audience, extra_instructions, animal_profile, host_profile, script_full, status, verification_notes, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'script_ready', ?, ?, ?)`
  ).bind(
    storyId, topic, normalizeTopic(topic), parsed.title || topic, duration, scenesArr.length,
    style, audience, extraInstructions, parsed.animal_profile || topic, ROMAN_HOST_CANON,
    scriptFull, parsed.verification_notes || "Verify all biological claims against primary sources.",
    now, now
  ).run();

  for (const s of scenesArr) {
    await env.DB.prepare(
      `INSERT INTO scenes (id, story_id, scene_number, heading, narration, visual_direction, image_prompt, needs_verification, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, '', ?, ?)`
    ).bind(
      crypto.randomUUID(), storyId, s.scene_number, s.heading || `Scene ${s.scene_number}`,
      s.narration || "", s.visual_direction || "", s.needs_verification ? 1 : 0, now
    ).run();
  }

  for (const src of research.sources) {
    await env.DB.prepare(
      `INSERT INTO sources (id, story_id, title, url, publisher, source_type, snippet, verified_human, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)`
    ).bind(
      crypto.randomUUID(), storyId, src.title, src.url, src.publisher, src.source_type, src.snippet, now
    ).run();
  }

  return await handleGetStory(storyId, env);
}

async function handleGeneratePrompts(storyId, env) {
  const story = await env.DB.prepare("SELECT * FROM stories WHERE id = ?").bind(storyId).first();
  if (!story) return json({ error: "Story not found." }, 404);
  const { results: scenes } = await env.DB.prepare(
    "SELECT * FROM scenes WHERE story_id = ? ORDER BY scene_number ASC"
  ).bind(storyId).all();

  const systemPrompt = `You are a cinematic wildlife art director writing OUTPUT B: detailed image-generation prompts.
Each prompt MUST match its corresponding scene accurately without contradicting the script.
Keep the animal appearance IDENTICAL across all scenes using the Animal Profile.
Whenever the Roman host appears, describe him consistently using the Host Profile.
Include: species, appearance, environment, position/activity, action, lighting, atmosphere, camera angle, composition, and visual details.
Return ONLY valid JSON:
{
  "prompts": [
    { "scene_number": 1, "image_prompt": "Detailed cinematic image prompt..." }
  ]
}`;
  const scenesText = scenes.map((s) =>
    `Scene ${s.scene_number} (${s.heading})\nNarration: ${s.narration}\nVisual Direction: ${s.visual_direction}`
  ).join("\n\n");

  const userPrompt = `Story Title: ${story.title}
Animal Profile (keep consistent): ${story.animal_profile}
Roman Host Profile (use whenever host appears): ${story.host_profile}

Scenes:
${scenesText}

Generate exactly ${scenes.length} detailed image prompts matching every scene.`;

  const raw = await callWorkersAI(env, systemPrompt, userPrompt, 3500);
  const parsed = extractJSON(raw);
  const now = Date.now();

  for (const p of parsed.prompts || []) {
    await env.DB.prepare(
      "UPDATE scenes SET image_prompt = ?, updated_at = ? WHERE story_id = ? AND scene_number = ?"
    ).bind(p.image_prompt || "", now, storyId, p.scene_number).run();
  }

  await env.DB.prepare("UPDATE stories SET status = 'complete', updated_at = ? WHERE id = ?")
    .bind(now, storyId).run();

  return await handleGetStory(storyId, env);
}

async function handleRegenerateScene(storyId, sceneId, request, env) {
  const { mode = "both", instruction = "" } = await request.json().catch(() => ({}));
  const story = await env.DB.prepare("SELECT * FROM stories WHERE id = ?").bind(storyId).first();
  const scene = await env.DB.prepare("SELECT * FROM scenes WHERE id = ? AND story_id = ?").bind(sceneId, storyId).first();
  if (!story || !scene) return json({ error: "Scene not found." }, 404);

  const systemPrompt = `You are regenerating ONE scene for an educational wildlife video hosted by a Roman naturalist.
Return ONLY valid JSON:
{
  "heading": "...",
  "narration": "...",
  "visual_direction": "...",
  "image_prompt": "..."
}`;

  const userPrompt = `Story: ${story.title} (${story.topic})
Animal Profile: ${story.animal_profile}
Host Profile: ${story.host_profile}
Current Scene ${scene.scene_number}:
Heading: ${scene.heading}
Narration: ${scene.narration}
Visual: ${scene.visual_direction}
Image Prompt: ${scene.image_prompt}
Regenerate mode: ${mode}
Extra direction: ${instruction || "Make it sharper, more engaging, and scientifically grounded."}`;

  const raw = await callWorkersAI(env, systemPrompt, userPrompt, 1200);
  const parsed = extractJSON(raw);
  const now = Date.now();

  await env.DB.prepare(
    "UPDATE scenes SET heading = ?, narration = ?, visual_direction = ?, image_prompt = ?, updated_at = ? WHERE id = ?"
  ).bind(
    parsed.heading || scene.heading,
    mode === "prompt" ? scene.narration : (parsed.narration || scene.narration),
    parsed.visual_direction || scene.visual_direction,
    mode === "script" ? scene.image_prompt : (parsed.image_prompt || scene.image_prompt),
    now,
    sceneId
  ).run();

  return await handleGetStory(storyId, env);
}
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

/* ---------------- COMPLETE FRONTEND UI ---------------- */

function getFrontendHTML() {
  return `<!DOCTYPE html>
<html lang="en" class="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Wildlife Studio — Roman Naturalist AI</title>
<script src="https://cdn.tailwindcss.com"><\/script>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>body{font-family:Inter,system-ui,sans-serif}</style>
</head>
<body class="bg-[#0B0F14] text-slate-200 min-h-screen">

<!-- Toast -->
<div id="toast" class="fixed bottom-4 right-4 z-50 hidden rounded-xl bg-slate-800 border border-amber-500/40 px-4 py-2.5 text-sm text-amber-200 shadow-xl"></div>

<!-- Login Screen -->
<div id="loginView" class="min-h-screen flex items-center justify-center p-4">
  <div class="w-full max-w-sm rounded-2xl border border-slate-800 bg-[#121821] p-7 shadow-2xl">
    <div class="w-11 h-11 rounded-xl bg-amber-500/20 text-amber-400 flex items-center justify-center font-bold text-lg mb-4">W</div>
    <h1 class="text-xl font-bold text-white mb-1">Wildlife Studio</h1>
    <p class="text-xs text-slate-400 mb-6">Project 1 • Roman Naturalist Script & Prompt Generator</p>
    <form id="loginForm" class="space-y-4">
      <div>
        <label class="block text-xs font-medium text-slate-300 mb-1.5">Application Password</label>
        <input id="loginPassword" type="password" required placeholder="Enter your password" class="w-full rounded-xl border border-slate-700 bg-[#0B0F14] px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-amber-500" />
      </div>
      <button type="submit" class="w-full rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold py-2.5 text-sm transition">Unlock Studio</button>
      <p id="loginError" class="text-xs text-red-400 hidden"></p>
    </form>
  </div>
</div>

<!-- Main App -->
<div id="appView" class="hidden min-h-screen flex flex-col lg:flex-row">
  <!-- Sidebar -->
  <aside id="appSidebar" class="w-full lg:w-72 border-b lg:border-b-0 lg:border-r border-slate-800 bg-[#121821] p-4 flex flex-col">
    <div class="flex items-center justify-between mb-4">
      <div>
        <h2 class="font-bold text-white text-sm">Wildlife Studio</h2>
        <p class="text-[11px] text-amber-400">Roman Naturalist AI</p>
      </div>
      <button onclick="logout()" class="text-xs text-slate-400 hover:text-white border border-slate-700 rounded-lg px-2.5 py-1">Log out</button>
    </div>
    <button onclick="showNewStory()" class="w-full rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold text-sm py-2 mb-3">+ New Wildlife Story</button>
    <input id="searchInput" oninput="loadStories()" placeholder="Search saved stories..." class="w-full rounded-xl border border-slate-700 bg-[#0B0F14] px-3 py-2 text-xs text-white mb-3 focus:outline-none focus:border-amber-500" />
    <div id="storyList" class="space-y-1.5 overflow-y-auto flex-1 max-h-60 lg:max-h-none"></div>
  </aside>
  <!-- Workspace -->
  <main class="flex-1 p-4 sm:p-8 overflow-y-auto max-w-5xl w-full mx-auto">
    <!-- New Story Form -->
    <div id="newStoryPanel" class="space-y-5">
      <h1 class="text-2xl font-bold text-white">Create New Wildlife Story</h1>
      <div id="dupWarning" class="hidden rounded-xl border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200"></div>
      <form id="genForm" class="rounded-2xl border border-slate-800 bg-[#121821] p-5 space-y-4">
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div class="sm:col-span-2">
            <label class="block text-xs text-slate-300 mb-1">Animal or Wildlife Topic *</label>
            <input id="fTopic" required onblur="checkDup()" placeholder="e.g., Mimic Octopus, Secretary Bird, Axolotl" class="w-full rounded-xl border border-slate-700 bg-[#0B0F14] px-3.5 py-2.5 text-sm text-white" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">Video Duration</label>
            <input id="fDuration" value="3 minutes" class="w-full rounded-xl border border-slate-700 bg-[#0B0F14] px-3.5 py-2.5 text-sm text-white" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">Number of Scenes (2–14)</label>
            <input id="fScenes" type="number" min="2" max="14" value="6" class="w-full rounded-xl border border-slate-700 bg-[#0B0F14] px-3.5 py-2.5 text-sm text-white" />
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">Storytelling Style</label>
            <select id="fStyle" class="w-full rounded-xl border border-slate-700 bg-[#0B0F14] px-3.5 py-2.5 text-sm text-white">
              <option>Wonder &amp; Discovery</option>
              <option>Survival Detective</option>
              <option>Gentle &amp; Poetic Naturalist</option>
              <option>Fast-Paced Surprising Facts</option>
            </select>
          </div>
          <div>
            <label class="block text-xs text-slate-300 mb-1">Target Audience</label>
            <input id="fAudience" value="General audience" class="w-full rounded-xl border border-slate-700 bg-[#0B0F14] px-3.5 py-2.5 text-sm text-white" />
          </div>
          <div class="sm:col-span-2">
            <label class="block text-xs text-slate-300 mb-1">Additional Instructions</label>
            <textarea id="fExtra" rows="2" placeholder="Optional: focus on a specific hunting strategy or habitat..." class="w-full rounded-xl border border-slate-700 bg-[#0B0F14] px-3.5 py-2.5 text-sm text-white"></textarea>
          </div>
        </div>
        <button id="genBtn" type="submit" class="rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold px-5 py-2.5 text-sm">Generate Script (Output A)</button>
      </form>
    </div>

    <!-- Story Detail Panel -->
    <div id="storyPanel" class="hidden space-y-6">
      <div class="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 id="sTitle" class="text-2xl font-bold text-white"></h1>
          <p id="sMeta" class="text-xs text-slate-400 mt-1"></p>
        </div>
        <div class="flex flex-wrap gap-2">
          <button onclick="generatePrompts()" id="promptBtn" class="rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold px-3.5 py-2 text-xs">Generate Image Prompts (B)</button>
          <button onclick="exportScript()" class="rounded-xl border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3 py-2 text-xs">Export Script</button>
          <button onclick="exportPrompts()" class="rounded-xl border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3 py-2 text-xs">Export Prompts</button>
          <button onclick="deleteCurrentStory()" class="rounded-xl border border-red-900/60 bg-red-950/40 text-red-300 hover:bg-red-900/50 px-3 py-2 text-xs">Delete</button>
        </div>
      </div>

      <!-- Tabs -->
      <div class="flex gap-2 border-b border-slate-800 pb-2 text-xs font-medium">
        <button onclick="setTab('script')" id="tab-script" class="rounded-lg bg-amber-500/20 text-amber-300 px-3 py-1.5">OUTPUT A: Script</button>
        <button onclick="setTab('prompts')" id="tab-prompts" class="rounded-lg text-slate-400 hover:text-white px-3 py-1.5">OUTPUT B: Image Prompts</button>
        <button onclick="setTab('sources')" id="tab-sources" class="rounded-lg text-slate-400 hover:text-white px-3 py-1.5">Research & Fact-Check</button>
      </div>

      <div id="tabContentScript" class="space-y-4"></div>
      <div id="tabContentPrompts" class="hidden space-y-4"></div>
      <div id="tabContentSources" class="hidden space-y-4"></div>
    </div>
  </main>
</div>

<script>
let current = null;
const $ = (id) => document.getElementById(id);

function notify(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.classList.remove('hidden');
  setTimeout(() => t.classList.add('hidden'), 2600);
}

function copyText(text) {
  const ta = document.createElement('textarea');
  ta.value = text;
  document.body.appendChild(ta);
  ta.select();
  document.execCommand('copy');
  ta.remove();
  notify('Copied to clipboard!');
}

function downloadFile(name, content) {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
}

async function api(url, opts = {}) {
  const res = await fetch(url, { headers: { 'Content-Type': 'application/json' }, ...opts });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Request failed');
  return data;
}

async function checkAuth() {
  const data = await api('/api/auth/check');
  if (data.authenticated) {
    $('loginView').classList.add('hidden');
    $('appView').classList.remove('hidden');
    loadStories();
  } else {
    $('loginView').classList.remove('hidden');
    $('appView').classList.add('hidden');
  }
}

$('loginForm').onsubmit = async (e) => {
  e.preventDefault();
  $('loginError').classList.add('hidden');
  try {
    await api('/api/auth/login', { method: 'POST', body: JSON.stringify({ password: $('loginPassword').value }) });
    checkAuth();
  } catch (err) {
    $('loginError').textContent = err.message;
    $('loginError').classList.remove('hidden');
  }
};

async function logout() {
  await api('/api/auth/logout', { method: 'POST' });
  checkAuth();
}

function showNewStory() {
  $('storyPanel').classList.add('hidden');
  $('newStoryPanel').classList.remove('hidden');
}

async function checkDup() {
  const topic = $('fTopic').value.trim();
  if (!topic) return;
  const data = await api('/api/stories/check-duplicate', { method: 'POST', body: JSON.stringify({ topic }) });
  const box = $('dupWarning');
  if (data.duplicate) {
    box.textContent = 'Heads up: You already covered a similar topic: ' + data.matches.map(m => m.title).join(', ');
    box.classList.remove('hidden');
  } else {
    box.classList.add('hidden');
  }
}
$('genForm').onsubmit = async (e) => {
  e.preventDefault();
  const btn = $('genBtn');
  btn.disabled = true;
  btn.textContent = 'Researching & writing script...';
  try {
    const data = await api('/api/stories/generate-script', {
      method: 'POST',
      body: JSON.stringify({
        topic: $('fTopic').value,
        duration: $('fDuration').value,
        sceneCount: Number($('fScenes').value),
        style: $('fStyle').value,
        audience: $('fAudience').value,
        extraInstructions: $('fExtra').value,
      }),
    });
    notify('Script generated & saved!');
    await loadStories();
    openStory(data.story.id);
  } catch (err) {
    notify(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Generate Script (Output A)';
  }
};

async function loadStories() {
  const q = encodeURIComponent($('searchInput').value.trim());
  const data = await api('/api/stories?q=' + q);
  const box = $('storyList');
  box.innerHTML = data.stories.map(s => `
    <button onclick="openStory('${s.id}')" class="w-full text-left rounded-xl px-3 py-2 text-xs hover:bg-slate-800/80 transition border border-transparent hover:border-slate-700">
      <div class="font-medium text-white truncate">${esc(s.title)}</div>
      <div class="text-[10px] text-slate-400">${esc(s.topic)} • ${s.scene_count} scenes</div>
    </button>
  `).join('') || '<p class="text-xs text-slate-500 px-2">No stories yet.</p>';
}

async function openStory(id) {
  current = await api('/api/stories/' + id);
  $('newStoryPanel').classList.add('hidden');
  $('storyPanel').classList.remove('hidden');
  $('sTitle').textContent = current.story.title;
  $('sMeta').textContent = `${current.story.topic} • ${current.story.duration} • ${current.story.style} • Status: ${current.story.status}`;
  renderStoryTabs();
  setTab('script');
}

function setTab(t) {
  for (const k of ['script', 'prompts', 'sources']) {
    $('tab-' + k).className = k === t
      ? 'rounded-lg bg-amber-500/20 text-amber-300 px-3 py-1.5'
      : 'rounded-lg text-slate-400 hover:text-white px-3 py-1.5';
    $('tabContent' + k[0].toUpperCase() + k.slice(1)).classList.toggle('hidden', k !== t);
  }
}

function esc(s) {
  return String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function renderStoryTabs() {
  const { story, scenes, sources } = current;

  $('tabContentScript').innerHTML = `
    <div class="rounded-2xl border border-slate-800 bg-[#121821] p-4 text-xs text-slate-300">
      <strong class="text-amber-400">Consistent Animal Profile:</strong> ${esc(story.animal_profile)}
    </div>
    ${scenes.map(s => `
      <div class="rounded-2xl border border-slate-800 bg-[#121821] p-4 space-y-2">
        <div class="flex items-center justify-between">
          <h3 class="font-semibold text-white text-sm">Scene ${s.scene_number}: ${esc(s.heading)}</h3>
          <div class="flex gap-1.5">
            <button onclick="regenScene('${s.id}','script')" class="text-[11px] rounded-lg border border-slate-700 px-2 py-1 hover:bg-slate-800">Regen Script</button>
            <button onclick="copyText(${JSON.stringify(s.narration)})" class="text-[11px] rounded-lg border border-slate-700 px-2 py-1 hover:bg-slate-800">Copy</button>
          </div>
        </div>
        <p class="text-sm text-slate-200 whitespace-pre-line">${esc(s.narration)}</p>
        <p class="text-xs text-amber-300/90">Visual: ${esc(s.visual_direction)}</p>
      </div>
    `).join('')}
  `;

  $('tabContentPrompts').innerHTML = scenes.map(s => `
    <div class="rounded-2xl border border-slate-800 bg-[#121821] p-4 space-y-2">
      <div class="flex items-center justify-between">
        <h3 class="font-semibold text-white text-sm">Scene ${s.scene_number} Image Prompt</h3>
        <div class="flex gap-1.5">
          <button onclick="regenScene('${s.id}','prompt')" class="text-[11px] rounded-lg border border-slate-700 px-2 py-1 hover:bg-slate-800">Regen Prompt</button>
          <button onclick="copyText(${JSON.stringify(s.image_prompt)})" class="text-[11px] rounded-lg border border-slate-700 px-2 py-1 hover:bg-slate-800">Copy Prompt</button>
        </div>
      </div>
      <p class="text-xs text-slate-200 leading-relaxed">${esc(s.image_prompt) || '<span class="text-slate-500">Click "Generate Image Prompts (B)" above.</span>'}</p>
    </div>
  `).join('');

  $('tabContentSources').innerHTML = `
    <div class="rounded-2xl border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-amber-200">
      <strong>Human Verification Notes:</strong> ${esc(story.verification_notes)}
    </div>
    ${sources.map(src => `
      <div class="rounded-2xl border border-slate-800 bg-[#121821] p-4 space-y-1">
        <div class="text-sm font-semibold text-white">${esc(src.title)}</div>
        <div class="text-[11px] text-amber-400">${esc(src.publisher)} • ${esc(src.source_type)}</div>
        <p class="text-xs text-slate-300">${esc(src.snippet)}</p>
        <a href="${esc(src.url)}" target="_blank" rel="noopener" class="inline-block text-xs text-sky-400 underline mt-1">Open source</a>
      </div>
    `).join('')}
  `;
}

async function generatePrompts() {
  const btn = $('promptBtn');
  btn.disabled = true;
  btn.textContent = 'Generating prompts...';
  try {
    current = await api('/api/stories/' + current.story.id + '/generate-prompts', { method: 'POST' });
    renderStoryTabs();
    setTab('prompts');
    notify('Image prompts generated!');
  } catch (err) {
    notify(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Generate Image Prompts (B)';
  }
}

async function regenScene(sceneId, mode) {
  notify('Regenerating scene...');
  current = await api('/api/stories/' + current.story.id + '/scenes/' + sceneId + '/regenerate', {
    method: 'POST',
    body: JSON.stringify({ mode }),
  });
  renderStoryTabs();
  notify('Scene updated!');
}

function exportScript() {
  if (!current) return;
  const txt = current.scenes.map(s => `SCENE ${s.scene_number}: ${s.heading}\n${s.narration}\n[Visual: ${s.visual_direction}]\n`).join('\n');
  downloadFile(`${current.story.topic.toLowerCase().replace(/\s+/g, '-')}-script.txt`, txt);
}

function exportPrompts() {
  if (!current) return;
  const txt = current.scenes.map(s => `SCENE ${s.scene_number} PROMPT:\n${s.image_prompt}\n`).join('\n');
  downloadFile(`${current.story.topic.toLowerCase().replace(/\s+/g, '-')}-prompts.txt`, txt);
}

async function deleteCurrentStory() {
  await api('/api/stories/' + current.story.id, { method: 'DELETE' });
  notify('Story deleted.');
  showNewStory();
  loadStories();
}

checkAuth();
<\/script>
</body>
</html>`;
}