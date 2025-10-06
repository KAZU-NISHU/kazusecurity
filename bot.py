# bot.py
"""
Discord Security Bot (simple, ready-to-run)
Features:
 - anti-spam (temp mute / kick)
 - anti-raid (detect many joins -> lock text channels)
 - invite/link blocker
 - basic moderation commands (kick, ban, mute, unmute)
 - logging to a configured text channel
Make sure to set DISCORD_TOKEN in .env (or environment).
"""

import os
import re
import time
import json
import asyncio
from collections import defaultdict, deque

import discord
from discord.ext import commands
from dotenv import load_dotenv

# --------------------------
# Configuration & env
# --------------------------
load_dotenv()
TOKEN = os.getenv("DISCORD_TOKEN")
if not TOKEN:
    raise RuntimeError("DISCORD_TOKEN not found in environment (.env).")

SETTINGS_FILE = "settings.json"

DEFAULT_SETTINGS = {
    "log_channel_id": None,
    "anti_spam": {
        "enabled": True,
        "messages_threshold": 5,
        "per_seconds": 6,
        "penalty": "mute",   # "mute" or "kick"
        "mute_seconds": 300
    },
    "anti_raid": {
        "enabled": True,
        "join_threshold": 6,
        "per_seconds": 8,
        "action": "lock_roles"  # "lock_roles" or "kick_new"
    },
    "invite_block": {
        "enabled": True
    }
}

def load_settings():
    try:
        with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
            s = json.load(f)
            # Merge defaults for missing keys
            def merge(d, default):
                for k, v in default.items():
                    if k not in d:
                        d[k] = v
                    elif isinstance(v, dict):
                        merge(d[k], v)
            merge(s, DEFAULT_SETTINGS)
            return s
    except FileNotFoundError:
        with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(DEFAULT_SETTINGS, f, indent=2)
        return DEFAULT_SETTINGS.copy()

def save_settings():
    with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
        json.dump(settings, f, indent=2)

settings = load_settings()

# --------------------------
# Intents & Bot init
# --------------------------
intents = discord.Intents.default()
intents.message_content = True
intents.members = True
intents.guilds = True

PREFIX = "!"
bot = commands.Bot(command_prefix=PREFIX, intents=intents, help_command=None)

# --------------------------
# Helpers & Globals
# --------------------------
INVITE_REGEX = re.compile(r"(?:discord(?:app)?\.com\/invite\/|discord\.gg\/)", re.IGNORECASE)

# message_times[guild_id][user_id] = deque([timestamps])
message_times = defaultdict(lambda: defaultdict(deque))
# recent_joins[guild_id] = deque([timestamps])
recent_joins = defaultdict(deque)

# Keep track of scheduled unmutes to avoid duplicate tasks for same user
scheduled_unmutes = set()  # (guild_id, user_id)

async def send_log(guild: discord.Guild, text: str):
    cid = settings.get("log_channel_id")
    if not cid:
        return
    ch = guild.get_channel(cid)
    if ch:
        try:
            await ch.send(text)
        except Exception:
            pass

# --------------------------
# Mute role management
# --------------------------
async def ensure_mute_role(guild: discord.Guild) -> discord.Role:
    role_name = "AutoMuted"
    role = discord.utils.get(guild.roles, name=role_name)
    if role:
        return role
    perms = discord.Permissions(send_messages=False, speak=False, add_reactions=False)
    try:
        role = await guild.create_role(name=role_name, permissions=perms, reason="Create mute role for security bot")
    except Exception:
        # Fallback: find a role that already denies send_messages
        for r in guild.roles:
            if not r.permissions.send_messages:
                return r
        raise
    # Deny send_messages in all text channels for this role (best-effort)
    for ch in guild.channels:
        try:
            await ch.set_permissions(role, send_messages=False, speak=False, add_reactions=False)
        except Exception:
            pass
    return role

async def apply_temp_mute(guild: discord.Guild, member: discord.Member, seconds: int, reason: str = None):
    if (guild.id, member.id) in scheduled_unmutes:
        # Already scheduled/unmuted; avoid duplicates
        return
    role = await ensure_mute_role(guild)
    try:
        await member.add_roles(role, reason=reason)
    except Exception:
        return
    await send_log(guild, f"🔇 Muted {member} for {seconds}s. Reason: {reason}")
    scheduled_unmutes.add((guild.id, member.id))
    async def _unmute_later():
        try:
            await asyncio.sleep(seconds)
            # re-fetch member to ensure current object
            m = guild.get_member(member.id)
            if m and role in m.roles:
                try:
                    await m.remove_roles(role, reason="Temporary mute expired")
                    await send_log(guild, f"🔊 Auto-unmuted {m}.")
                except Exception:
                    pass
        finally:
            scheduled_unmutes.discard((guild.id, member.id))
    bot.loop.create_task(_unmute_later())

# --------------------------
# Events
# --------------------------
@bot.event
async def on_ready():
    print(f"Logged in as {bot.user} (ID: {bot.user.id})")
    await bot.change_presence(activity=discord.Activity(type=discord.ActivityType.watching, name="server security"))
    print("Bot is ready.")

@bot.event
async def on_message(message: discord.Message):
    # ignore bots
    if not message.guild or message.author.bot:
        return await bot.process_commands(message)

    guild = message.guild
    author = message.author

    # Invite/link blocking
    if settings.get("invite_block", {}).get("enabled", True):
        if INVITE_REGEX.search(message.content):
            try:
                await message.delete()
            except Exception:
                pass
            await send_log(guild, f"🔗 Invite/link deleted from {author} in {message.channel.mention}")
            try:
                await message.channel.send(f"{author.mention}, invite links are not allowed here.")
            except Exception:
                pass
            return  # skip spam checks for deleted messages

    # Anti-spam (sliding window)
    if settings.get("anti_spam", {}).get("enabled", True):
        cfg = settings["anti_spam"]
        now = time.time()
        dq = message_times[guild.id][author.id]
        dq.append(now)
        # remove old timestamps
        while dq and now - dq[0] > cfg["per_seconds"]:
            dq.popleft()
        if len(dq) >= cfg["messages_threshold"]:
            penalty = cfg.get("penalty", "mute")
            if penalty == "mute":
                await apply_temp_mute(guild, author, cfg.get("mute_seconds", 300), reason="Auto anti-spam")
                await send_log(guild, f"🤐 Auto-muted {author} for spamming.")
            elif penalty == "kick":
                try:
                    await guild.kick(author, reason="Auto anti-spam")
                    await send_log(guild, f"👢 Auto-kicked {author} for spamming.")
                except Exception as e:
                    await send_log(guild, f"Failed to auto-kick {author}: {e}")
            dq.clear()
            try:
                await message.channel.send(f"{author.mention}, stop spamming — action taken.")
            except Exception:
                pass
            return

    await bot.process_commands(message)

@bot.event
async def on_member_join(member: discord.Member):
    guild = member.guild
    if not settings.get("anti_raid", {}).get("enabled", True):
        return
    cfg = settings["anti_raid"]
    now = time.time()
    dq = recent_joins[guild.id]
    dq.append(now)
    # clean old
    while dq and now - dq[0] > cfg["per_seconds"]:
        dq.popleft()
    if len(dq) >= cfg["join_threshold"]:
        # suspected raid
        await send_log(guild, f"⚠️ Possible raid detected: {len(dq)} joins within {cfg['per_seconds']}s.")
        action = cfg.get("action", "lock_roles")
        if action == "lock_roles":
            # Attempt to lock @everyone send_messages in text channels (best-effort)
            for ch in guild.text_channels:
                try:
                    await ch.set_permissions(guild.default_role, send_messages=False, reason="Anti-raid lock")
                except Exception:
                    pass
            await send_log(guild, "🔒 Server temporarily locked (send_messages disabled for @everyone). Admins should inspect.")
        elif action == "kick_new":
            # Aggressive: try to kick recent joiners (usually not recommended)
            await send_log(guild, "Action kick_new configured — manual review recommended. (Not auto-kicking in default implementation.)")
        dq.clear()

# --------------------------
# Commands (moderation & admin)
# --------------------------
@commands.has_permissions(kick_members=True)
@bot.command(name="kick")
async def cmd_kick(ctx, member: discord.Member, *, reason: str = None):
    try:
        await member.kick(reason=reason)
        await ctx.send(f"🚪 {member} kicked.")
        await send_log(ctx.guild, f"👢 {ctx.author} kicked {member}. Reason: {reason}")
    except Exception as e:
        await ctx.send(f"Failed to kick: {e}")

@commands.has_permissions(ban_members=True)
@bot.command(name="ban")
async def cmd_ban(ctx, member: discord.Member, *, reason: str = None):
    try:
        await member.ban(reason=reason)
        await ctx.send(f"🔨 {member} banned.")
        await send_log(ctx.guild, f"🔨 {ctx.author} banned {member}. Reason: {reason}")
    except Exception as e:
        await ctx.send(f"Failed to ban: {e}")

@commands.has_permissions(manage_roles=True)
@bot.command(name="mute")
async def cmd_mute(ctx, member: discord.Member, seconds: int = 300, *, reason: str = None):
    await apply_temp_mute(ctx.guild, member, seconds, reason=f"Manual mute by {ctx.author}: {reason}")
    await ctx.send(f"Muted {member} for {seconds} seconds.")
    await send_log(ctx.guild, f"🔇 {ctx.author} muted {member} for {seconds}s. Reason: {reason}")

@commands.has_permissions(manage_roles=True)
@bot.command(name="unmute")
async def cmd_unmute(ctx, member: discord.Member):
    role = discord.utils.get(ctx.guild.roles, name="AutoMuted")
    if role and role in member.roles:
        try:
            await member.remove_roles(role, reason=f"Unmute by {ctx.author}")
            await ctx.send(f"Unmuted {member}.")
            await send_log(ctx.guild, f"🔊 {ctx.author} unmuted {member}.")
        except Exception as e:
            await ctx.send(f"Failed to unmute: {e}")
    else:
        await ctx.send("Member is not muted.")

@commands.has_permissions(administrator=True)
@bot.command(name="setlog")
async def cmd_setlog(ctx, channel: discord.TextChannel = None):
    if channel is None:
        settings["log_channel_id"] = None
        save_settings()
        await ctx.send("Log channel cleared.")
        return
    settings["log_channel_id"] = channel.id
    save_settings()
    await ctx.send(f"Log channel set to {channel.mention}.")

@bot.command(name="status")
async def cmd_status(ctx):
    s = settings
    text = "Security Bot Status:\n"
    text += f"- Anti-spam: {'ON' if s['anti_spam']['enabled'] else 'OFF'}\n"
    text += f"- Anti-raid: {'ON' if s['anti_raid']['enabled'] else 'OFF'}\n"
    text += f"- Invite block: {'ON' if s['invite_block']['enabled'] else 'OFF'}\n"
    await ctx.send(text)

@bot.command(name="help")
async def cmd_help(ctx):
    h = (
        "**Security Bot Commands**\n"
        "`!kick @user [reason]`  - Kick member (requires Kick)\n"
        "`!ban @user [reason]`   - Ban member (requires Ban)\n"
        "`!mute @user [seconds] [reason]` - Temp mute (requires Manage Roles)\n"
        "`!unmute @user` - Unmute\n"
        "`!setlog #channel` - set logging channel (admin)\n"
        "`!status` - show basic status\n"
    )
    await ctx.send(h)

# --------------------------
# Run
# --------------------------
if __name__ == "__main__":
    try:
        bot.run(TOKEN)
    except Exception as e:
        print("Failed to start bot:", e)
