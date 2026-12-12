-- =====================================================================
--  PinQuiz database setup
--  Paste ALL of this into Supabase → SQL Editor → New query → Run.
--  It is safe to run more than once.
-- =====================================================================

-- ---------- 1. Profiles (one per account, holds the username) ----------
create table if not exists public.profiles (
  id         uuid primary key references auth.users(id) on delete cascade,
  username   text not null check (char_length(username) between 3 and 24),
  created_at timestamptz not null default now()
);
create unique index if not exists profiles_username_lower on public.profiles (lower(username));
alter table public.profiles enable row level security;

-- (who can see profiles is set in section 1c)
-- Players can change their own username (only that column; letters, numbers, - and _ only).
-- The rule that allows it is in section 1b.
alter table public.profiles drop constraint if exists profiles_username_format;
alter table public.profiles add constraint profiles_username_format
  check (username ~ '^[A-Za-z0-9_-]{3,24}$') not valid;

-- Make a profile automatically when someone signs up
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
declare
  base  text;
  final text;
  n     int := 0;
begin
  base := left(regexp_replace(coalesce(new.raw_user_meta_data->>'username', ''), '[^A-Za-z0-9_-]', '', 'g'), 20);
  if char_length(base) < 3 then
    -- No username typed (e.g. signed in with Google): pick a cute random name,
    -- so a player's real name or email never shows up on public leaderboards.
    base := (array['Pink','Sunny','Starry','Lucky','Happy','Mint','Lilac','Comet','Cozy','Sparkly','Peachy','Bubbly'])[1 + floor(random() * 12)::int]
         || (array['Panda','Bunny','Kitty','Fox','Otter','Koala','Penguin','Hamster','Owl','Dolphin','Bear','Duckling'])[1 + floor(random() * 12)::int]
         || (1000 + floor(random() * 9000)::int)::text;
  end if;
  final := base;
  while exists (select 1 from public.profiles where lower(username) = lower(final)) loop
    n := n + 1;
    final := left(base, 20) || n::text;
  end loop;
  insert into public.profiles (id, username) values (new.id, final);
  -- while the site is public, everyone who signs up is a member; while it's private they need the invite code
  if not public.site_is_private() then
    insert into public.members (user_id) values (new.id) on conflict do nothing;
  end if;
  return new;
end $$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- ---------- 1b. Moderators and bans (added in versions 8 and 9) ----------
-- Moderators: added only in the SQL Editor (see "Make yourself a moderator" at the very bottom).
create table if not exists public.moderators (
  user_id  uuid primary key references public.profiles(id) on delete cascade,
  added_at timestamptz not null default now()
);
alter table public.moderators enable row level security;   -- no rules = the website can't read or change it

create or replace function public.is_moderator()
returns boolean language sql stable security definer set search_path = public as $$
  select auth.uid() is not null and exists (select 1 from public.moderators where user_id = auth.uid());
$$;
grant execute on function public.is_moderator() to anon, authenticated;

-- Banned players can still play and keep collections, but can't make games, save scores, report or rename.
-- Their games, scores and collections are hidden from everyone else. Only moderators can ban (see section 5).
create table if not exists public.bans (
  user_id   uuid primary key references public.profiles(id) on delete cascade,
  reason    text not null default '' check (char_length(reason) <= 300),
  banned_at timestamptz not null default now()
);
alter table public.bans enable row level security;
drop policy if exists "Players see their own ban" on public.bans;
create policy "Players see their own ban" on public.bans for select to authenticated using (user_id = auth.uid());

create or replace function public.is_banned(uid uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select uid is not null and exists (select 1 from public.bans where user_id = uid);
$$;
grant execute on function public.is_banned(uuid) to anon, authenticated;

-- (banned players can't rename themselves)
drop policy if exists "Players rename themselves" on public.profiles;
create policy "Players rename themselves" on public.profiles for update to authenticated
  using (id = auth.uid()) with check (id = auth.uid() and not public.is_banned(auth.uid()));

-- ---------- 1c. Private site and invite code (added in version 22) ----------
-- When the site is private, only members (and moderators) can see or add anything.
-- New players become members by entering the invite code. Change both on the Moderation page.
create table if not exists public.site_settings (
  id             int primary key default 1 check (id = 1),
  is_private     boolean not null default true,
  invite_code    text not null default '',
  members_seeded boolean not null default false
);
alter table public.site_settings enable row level security;   -- no rules = only the functions below can use it
insert into public.site_settings (id, invite_code)
values (1, 'hikari-' || substr(md5(random()::text || clock_timestamp()::text), 1, 6))
on conflict (id) do nothing;

create table if not exists public.members (
  user_id   uuid primary key references public.profiles(id) on delete cascade,
  joined_at timestamptz not null default now()
);
alter table public.members enable row level security;

create table if not exists public.invite_attempts (
  user_id uuid not null references public.profiles(id) on delete cascade,
  at      timestamptz not null default now()
);
create index if not exists invite_attempts_user on public.invite_attempts (user_id, at);
alter table public.invite_attempts enable row level security;

-- Everyone who already has an account becomes a member (only the first time this runs)
do $$
begin
  if not (select members_seeded from public.site_settings where id = 1) then
    insert into public.members (user_id) select id from public.profiles on conflict do nothing;
    update public.site_settings set members_seeded = true where id = 1;
  end if;
end $$;

create or replace function public.site_is_private()
returns boolean language sql stable security definer set search_path = public as $$
  select coalesce((select is_private from public.site_settings where id = 1), false);
$$;
create or replace function public.is_member()
returns boolean language sql stable security definer set search_path = public as $$
  select auth.uid() is not null
     and (exists (select 1 from public.members where user_id = auth.uid())
          or exists (select 1 from public.moderators where user_id = auth.uid()));
$$;
-- can this visitor see the site's content? (always yes while the site is public)
create or replace function public.can_view()
returns boolean language sql stable security definer set search_path = public as $$
  select not public.site_is_private() or public.is_member();
$$;
grant execute on function public.site_is_private() to anon, authenticated;
grant execute on function public.is_member()       to anon, authenticated;
grant execute on function public.can_view()        to anon, authenticated;

-- What the website asks first: is the site private, and is this visitor a member?
create or replace function public.site_status()
returns json language sql stable security definer set search_path = public as $$
  select json_build_object('private', public.site_is_private(), 'member', public.is_member());
$$;
grant execute on function public.site_status() to anon, authenticated;

-- A new player types the invite code. Too many wrong tries in an hour and they have to wait.
create or replace function public.redeem_invite(code text)
returns boolean language plpgsql security definer set search_path = public as $$
declare
  real text;
begin
  if auth.uid() is null then raise exception 'Please log in first.'; end if;
  if public.is_member() then return true; end if;
  if (select count(*) from public.invite_attempts where user_id = auth.uid() and at > now() - interval '1 hour') >= 10 then
    raise exception 'Too many wrong codes. Please wait an hour and try again.';
  end if;
  select invite_code into real from public.site_settings where id = 1;
  if coalesce(real, '') <> '' and lower(trim(coalesce(code, ''))) = lower(real) then
    insert into public.members (user_id) values (auth.uid()) on conflict do nothing;
    delete from public.invite_attempts where user_id = auth.uid();
    return true;
  end if;
  insert into public.invite_attempts (user_id) values (auth.uid());
  return false;
end $$;
revoke all on function public.redeem_invite(text) from public, anon;
grant execute on function public.redeem_invite(text) to authenticated;

-- Moderators: see and change the settings, see who is waiting, and let someone in without the code
create or replace function public.mod_site_settings()
returns json language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  return (select json_build_object('private', s.is_private, 'invite_code', s.invite_code,
            'members', (select count(*) from public.members), 'accounts', (select count(*) from public.profiles),
            -- people who signed up but haven't entered the code yet (version 24), newest first
            'waiting_count', (select count(*) from public.profiles p
                               where not exists (select 1 from public.members mb where mb.user_id = p.id)
                                 and not exists (select 1 from public.moderators m where m.user_id = p.id)),
            'waiting', coalesce((select json_agg(w) from (
                select p.id, p.username, p.created_at,
                       exists (select 1 from public.bans b where b.user_id = p.id) as banned
                from public.profiles p
                where not exists (select 1 from public.members mb where mb.user_id = p.id)
                  and not exists (select 1 from public.moderators m where m.user_id = p.id)
                order by p.created_at desc
                limit 200) w), '[]'::json))
          from public.site_settings s where s.id = 1);
end $$;
create or replace function public.mod_set_private(on_off boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  update public.site_settings set is_private = on_off where id = 1;
end $$;
create or replace function public.mod_set_invite_code(code text)
returns void language plpgsql security definer set search_path = public as $$
declare
  c text := trim(coalesce(code, ''));
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  if c !~ '^[A-Za-z0-9_-]{6,40}$' then
    raise exception 'Invite codes need 6 to 40 letters, numbers, - or _ (no spaces).';
  end if;
  update public.site_settings set invite_code = c where id = 1;
end $$;
create or replace function public.mod_add_member(uid uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  insert into public.members (user_id) values (uid) on conflict do nothing;
end $$;
revoke all on function public.mod_site_settings()          from public, anon;
revoke all on function public.mod_set_private(boolean)     from public, anon;
revoke all on function public.mod_set_invite_code(text)    from public, anon;
revoke all on function public.mod_add_member(uuid)         from public, anon;
grant execute on function public.mod_site_settings()       to authenticated;
grant execute on function public.mod_set_private(boolean)  to authenticated;
grant execute on function public.mod_set_invite_code(text) to authenticated;
grant execute on function public.mod_add_member(uuid)      to authenticated;

-- Profiles: members see everyone's; anyone always sees their own
drop policy if exists "Profiles are public" on public.profiles;
create policy "Profiles are public" on public.profiles for select using (id = auth.uid() or public.can_view());

-- ---------- 2. Games ----------
create table if not exists public.games (
  id            uuid primary key default gen_random_uuid(),
  owner_id      uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  title         text not null check (char_length(title) between 1 and 120),
  description   text not null default '' check (char_length(description) <= 1000),
  category      text not null default 'Other',
  image_url     text not null,
  image_path    text,
  img_w         int  not null default 700,
  img_h         int  not null default 550,
  pins          jsonb not null default '[]'::jsonb check (jsonb_array_length(pins) <= 300),
  is_public     boolean not null default true,
  plays         int  not null default 0,
  credit_name   text,
  credit_url    text,
  source_url    text,
  source_site   text,
  credit_locked boolean not null default false,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now()
);
-- How many chances players get (added in version 2; safe if it already exists)
alter table public.games add column if not exists chances text not null default 'all';
alter table public.games drop constraint if exists games_chances_check;
alter table public.games add constraint games_chances_check
  check (chances in ('all', 'lives1', 'lives3', 'lives5', 'lives10', 'perdot1', 'perdot3'));
-- "Group questions with same text" (added in version 3)
alter table public.games add column if not exists group_same boolean not null default false;
create index if not exists games_public_plays   on public.games (is_public, plays desc);
create index if not exists games_public_created on public.games (is_public, created_at desc);
create index if not exists games_owner          on public.games (owner_id);
alter table public.games enable row level security;

drop policy if exists "Public games are visible"  on public.games;
drop policy if exists "Owners see their games"     on public.games;
drop policy if exists "Users create own games"     on public.games;
drop policy if exists "Owners update their games"  on public.games;
drop policy if exists "Owners delete their games"  on public.games;
create policy "Public games are visible" on public.games for select using (is_public and not public.is_banned(owner_id) and public.can_view());
create policy "Owners see their games"    on public.games for select using (owner_id = auth.uid());
create policy "Users create own games"    on public.games for insert with check (owner_id = auth.uid() and not public.is_banned(auth.uid()) and public.can_view());
create policy "Owners update their games" on public.games for update using (owner_id = auth.uid()) with check (owner_id = auth.uid() and not public.is_banned(auth.uid()) and public.can_view());
create policy "Owners delete their games" on public.games for delete using (owner_id = auth.uid());

-- Protect play counts, and keep credits on imported/copied games from being removed
create or replace function public.games_before_write()
returns trigger language plpgsql as $$
begin
  if tg_op = 'UPDATE' then
    new.owner_id   := old.owner_id;
    new.created_at := old.created_at;
    if coalesce(current_setting('app.bump_plays', true), '') <> '1' then
      new.plays := old.plays;
    end if;
    if old.credit_locked then
      new.credit_name   := old.credit_name;
      new.credit_url    := old.credit_url;
      new.source_url    := old.source_url;
      new.source_site   := old.source_site;
      new.credit_locked := true;
    end if;
  else
    new.plays := 0;
  end if;
  new.updated_at := now();
  return new;
end $$;

drop trigger if exists games_before_write on public.games;
create trigger games_before_write
  before insert or update on public.games
  for each row execute function public.games_before_write();

-- Open a game by its link (works for public AND unlisted games)
create or replace function public.get_game(gid uuid)
returns json language sql stable security definer set search_path = public as $$
  select row_to_json(t) from (
    select g.*, p.username as owner_name
    from public.games g join public.profiles p on p.id = g.owner_id
    where g.id = gid
      and (not public.is_banned(g.owner_id) or g.owner_id = auth.uid() or public.is_moderator())
      and public.can_view()
  ) t;
$$;

-- Count a finished play
create or replace function public.increment_plays(gid uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.can_view() then return; end if;
  perform set_config('app.bump_plays', '1', true);
  update public.games set plays = plays + 1 where id = gid;
end $$;

grant execute on function public.get_game(uuid)        to anon, authenticated;
grant execute on function public.increment_plays(uuid) to anon, authenticated;

-- ---------- 3. Scores (leaderboards) ----------
create table if not exists public.scores (
  id         bigint generated always as identity primary key,
  game_id    uuid not null references public.games(id) on delete cascade,
  user_id    uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  score      int  not null check (score between 0 and 100),
  time_ms    int  not null check (time_ms >= 0),
  created_at timestamptz not null default now()
);
alter table public.scores add column if not exists mistakes int not null default 0 check (mistakes >= 0);
alter table public.scores add column if not exists chances  text not null default 'all';
alter table public.scores add column if not exists grouped  boolean not null default false;
create index if not exists scores_game on public.scores (game_id, score desc, time_ms asc);
alter table public.scores enable row level security;

-- Every score remembers the game's chance setting, and impossible times are refused
create or replace function public.scores_before_insert()
returns trigger language plpgsql security definer set search_path = public as $$
declare
  g public.games;
  questions int;
begin
  select * into g from public.games where id = new.game_id;
  if not found then raise exception 'Game not found'; end if;
  new.chances    := g.chances;
  new.grouped    := g.group_same;
  new.created_at := now();
  if g.group_same then
    select count(distinct lower(trim(p->>'label'))) into questions from jsonb_array_elements(g.pins) p;
  else
    questions := jsonb_array_length(g.pins);
  end if;
  if new.score > 0 and new.time_ms < 150 * ceil(new.score / 100.0 * greatest(1, questions)) then
    raise exception 'That score is too fast to be real';
  end if;
  return new;
end $$;

drop trigger if exists scores_before_insert on public.scores;
create trigger scores_before_insert
  before insert on public.scores
  for each row execute function public.scores_before_insert();

-- Top 10: each player's best run, most accurate first, then fastest
create or replace function public.leaderboard(gid uuid)
returns table (rank bigint, username text, score int, time_ms int, mistakes int, played_at timestamptz, is_me boolean)
language sql stable security definer set search_path = public as $$
  with best as (
    select distinct on (s.user_id) s.*
    from public.scores s join public.games g on g.id = s.game_id
    where s.game_id = gid and s.chances = g.chances and s.grouped = g.group_same
      and not exists (select 1 from public.bans x where x.user_id = s.user_id)
      and public.can_view()
    order by s.user_id, s.score desc, s.time_ms asc, s.created_at asc
  )
  select row_number() over (order by b.score desc, b.time_ms asc, b.created_at asc),
         p.username, b.score, b.time_ms, b.mistakes, b.created_at, (b.user_id = auth.uid())
  from best b join public.profiles p on p.id = b.user_id
  order by b.score desc, b.time_ms asc, b.created_at asc
  limit 10;
$$;

-- Where the logged-in player stands on a game (even outside the top 10)
create or replace function public.my_rank(gid uuid)
returns table (rank bigint, score int, time_ms int, mistakes int, players bigint)
language sql stable security definer set search_path = public as $$
  with best as (
    select distinct on (s.user_id) s.*
    from public.scores s join public.games g on g.id = s.game_id
    where s.game_id = gid and s.chances = g.chances and s.grouped = g.group_same
      and not exists (select 1 from public.bans x where x.user_id = s.user_id)
      and public.can_view()
    order by s.user_id, s.score desc, s.time_ms asc, s.created_at asc
  ), ranked as (
    select b.*, row_number() over (order by b.score desc, b.time_ms asc, b.created_at asc) as rk,
           count(*) over () as total
    from best b
  )
  select rk, score, time_ms, mistakes, total from ranked where user_id = auth.uid();
$$;

-- Let a player delete their own account (their games and scores go with it)
create or replace function public.delete_my_account()
returns void language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then raise exception 'Please log in first.'; end if;
  delete from auth.users where id = auth.uid();
end $$;
revoke all on function public.delete_my_account() from public, anon;
grant execute on function public.delete_my_account() to authenticated;

grant execute on function public.leaderboard(uuid) to anon, authenticated;
grant execute on function public.my_rank(uuid)     to anon, authenticated;

drop policy if exists "Scores are public"      on public.scores;
drop policy if exists "Players add own scores" on public.scores;
create policy "Scores are public"      on public.scores for select using (public.can_view());
create policy "Players add own scores" on public.scores for insert with check (user_id = auth.uid() and not public.is_banned(auth.uid()) and public.can_view());

-- ---------- 3b. Collections (added in version 10) ----------
-- Players group any games (their own or anyone's) into collections.
-- Public collections can be browsed by everyone; private ones only by their owner.
create table if not exists public.collections (
  id          uuid primary key default gen_random_uuid(),
  owner_id    uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  title       text not null check (char_length(trim(title)) between 1 and 80),
  description text not null default '' check (char_length(description) <= 500),
  is_public   boolean not null default true,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create index if not exists collections_owner  on public.collections (owner_id);
create index if not exists collections_public on public.collections (is_public, updated_at desc);
alter table public.collections enable row level security;

create table if not exists public.collection_games (
  collection_id uuid not null references public.collections(id) on delete cascade,
  game_id       uuid not null references public.games(id) on delete cascade,
  position      int  not null default 0,
  added_at      timestamptz not null default now(),
  primary key (collection_id, game_id)
);
create index if not exists collection_games_game on public.collection_games (game_id);
alter table public.collection_games enable row level security;

-- Is this collection mine? (Banned players can still keep collections; they're just hidden from everyone else.)
create or replace function public.owns_collection(cid uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.collections where id = cid and owner_id = auth.uid());
$$;
grant execute on function public.owns_collection(uuid) to authenticated;

-- Keep owners and dates honest, and limit each player to 100 collections
create or replace function public.collections_before_write()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'UPDATE' then
    new.owner_id   := old.owner_id;
    new.created_at := old.created_at;
  else
    new.created_at := now();
    if (select count(*) from public.collections where owner_id = new.owner_id) >= 100 then
      raise exception 'You can have up to 100 collections.';
    end if;
  end if;
  new.title := trim(new.title);
  new.updated_at := now();
  return new;
end $$;
drop trigger if exists collections_before_write on public.collections;
create trigger collections_before_write
  before insert or update on public.collections
  for each row execute function public.collections_before_write();

-- New games go to the end of the collection; up to 500 games per collection
create or replace function public.collection_games_before_insert()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if (select count(*) from public.collection_games where collection_id = new.collection_id) >= 500 then
    raise exception 'A collection can hold up to 500 games.';
  end if;
  new.position := coalesce((select max(position) + 1 from public.collection_games where collection_id = new.collection_id), 0);
  new.added_at := now();
  update public.collections set updated_at = now() where id = new.collection_id;
  return new;
end $$;
drop trigger if exists collection_games_before_insert on public.collection_games;
create trigger collection_games_before_insert
  before insert on public.collection_games
  for each row execute function public.collection_games_before_insert();

drop policy if exists "Collections are visible"       on public.collections;
drop policy if exists "Players make collections"      on public.collections;
drop policy if exists "Owners change collections"     on public.collections;
drop policy if exists "Owners delete collections"     on public.collections;
create policy "Collections are visible"   on public.collections for select
  using ((is_public and not public.is_banned(owner_id) and public.can_view()) or owner_id = auth.uid() or public.is_moderator());
create policy "Players make collections"  on public.collections for insert to authenticated
  with check (owner_id = auth.uid() and public.can_view());
create policy "Owners change collections" on public.collections for update to authenticated
  using (owner_id = auth.uid()) with check (owner_id = auth.uid());
create policy "Owners delete collections" on public.collections for delete to authenticated
  using (owner_id = auth.uid() or public.is_moderator());

drop policy if exists "Owners see collection games"    on public.collection_games;
drop policy if exists "Owners add collection games"    on public.collection_games;
drop policy if exists "Owners remove collection games" on public.collection_games;
create policy "Owners see collection games"    on public.collection_games for select to authenticated using (public.owns_collection(collection_id));
create policy "Owners add collection games"    on public.collection_games for insert to authenticated with check (public.owns_collection(collection_id) and public.can_view());
create policy "Owners remove collection games" on public.collection_games for delete to authenticated using (public.owns_collection(collection_id));

-- Which games in a collection this visitor may see: public games, plus unlisted games only
-- for the collection's owner (who had the link) and the game's own creator.
-- Games by banned players are hidden (except to moderators).
create or replace function public.collection_game_rows(cid uuid, cowner uuid)
returns table (g json, pos int)
language sql stable security definer set search_path = public as $$
  select row_to_json(x), x.position from (
    select g.id, g.title, g.category, g.image_url, g.img_w, g.img_h, g.pins, g.plays, g.chances, g.group_same,
           g.credit_name, g.is_public, g.owner_id, p.username as owner_name, cg.position
    from public.collection_games cg
    join public.games g on g.id = cg.game_id
    join public.profiles p on p.id = g.owner_id
    where cg.collection_id = cid
      and (g.is_public or g.owner_id = auth.uid() or cowner = auth.uid() or public.is_moderator())
      and (not public.is_banned(g.owner_id) or g.owner_id = auth.uid() or public.is_moderator())
  ) x;
$$;
revoke all on function public.collection_game_rows(uuid, uuid) from public, anon, authenticated;

-- One collection with its games (null if this visitor can't see it)
create or replace function public.get_collection(cid uuid)
returns json language sql stable security definer set search_path = public as $$
  select json_build_object(
    'id', c.id, 'title', c.title, 'description', c.description, 'is_public', c.is_public,
    'owner_id', c.owner_id, 'owner_name', p.username, 'created_at', c.created_at, 'updated_at', c.updated_at,
    'games', coalesce((select json_agg(r.g order by r.pos) from public.collection_game_rows(c.id, c.owner_id) r), '[]'::json))
  from public.collections c join public.profiles p on p.id = c.owner_id
  where c.id = cid
    and ((c.is_public and not public.is_banned(c.owner_id) and public.can_view()) or c.owner_id = auth.uid() or public.is_moderator());
$$;

-- Public collections for the Collections page (newest activity first)
create or replace function public.list_collections(q text, lim int, off int)
returns json language sql stable security definer set search_path = public as $$
  select coalesce(json_agg(x order by x.updated_at desc), '[]'::json) from (
    select c.id, c.title, c.is_public, c.updated_at, p.username as owner_name,
           (select count(*) from public.collection_game_rows(c.id, c.owner_id)) as game_count,
           (select r.g->>'image_url' from public.collection_game_rows(c.id, c.owner_id) r order by r.pos limit 1) as cover
    from public.collections c join public.profiles p on p.id = c.owner_id
    where c.is_public and not public.is_banned(c.owner_id) and public.can_view()
      and (coalesce(trim(q), '') = '' or strpos(lower(c.title), lower(trim(q))) > 0)
    order by c.updated_at desc
    limit least(greatest(coalesce(lim, 24), 1), 60) offset greatest(coalesce(off, 0), 0)
  ) x;
$$;

-- The logged-in player's own collections (and whether each already has a given game)
create or replace function public.my_collections(gid uuid)
returns json language sql stable security definer set search_path = public as $$
  select coalesce(json_agg(x order by x.updated_at desc), '[]'::json) from (
    select c.id, c.title, c.is_public, c.updated_at, p.username as owner_name,
           (select count(*) from public.collection_game_rows(c.id, c.owner_id)) as game_count,
           (select r.g->>'image_url' from public.collection_game_rows(c.id, c.owner_id) r order by r.pos limit 1) as cover,
           exists (select 1 from public.collection_games cg where cg.collection_id = c.id and cg.game_id = gid) as has_game
    from public.collections c join public.profiles p on p.id = c.owner_id
    where c.owner_id = auth.uid()
  ) x;
$$;

-- One player's collections, for their profile page (added in version 16).
-- Everyone sees their public ones; the player also sees their private ones; banned players' are hidden.
create or replace function public.user_collections(uid uuid)
returns json language sql stable security definer set search_path = public as $$
  select coalesce(json_agg(x order by x.updated_at desc), '[]'::json) from (
    select c.id, c.title, c.is_public, c.updated_at, p.username as owner_name,
           (select count(*) from public.collection_game_rows(c.id, c.owner_id)) as game_count,
           (select r.g->>'image_url' from public.collection_game_rows(c.id, c.owner_id) r order by r.pos limit 1) as cover
    from public.collections c join public.profiles p on p.id = c.owner_id
    where c.owner_id = uid
      and ((c.is_public and not public.is_banned(c.owner_id) and public.can_view()) or c.owner_id = auth.uid() or public.is_moderator())
  ) x;
$$;
grant execute on function public.user_collections(uuid) to anon, authenticated;

-- Move a game up (-1) or down (+1) in a collection
create or replace function public.collection_move(cid uuid, gid uuid, dir int)
returns void language plpgsql security definer set search_path = public as $$
declare
  cur int;
  other_game uuid;
  other_pos int;
begin
  if not public.owns_collection(cid) then raise exception 'You can only change your own collections.'; end if;
  select position into cur from public.collection_games where collection_id = cid and game_id = gid;
  if not found then return; end if;
  if dir < 0 then
    select game_id, position into other_game, other_pos from public.collection_games
      where collection_id = cid and position < cur order by position desc limit 1;
  else
    select game_id, position into other_game, other_pos from public.collection_games
      where collection_id = cid and position > cur order by position asc limit 1;
  end if;
  if other_game is null then return; end if;
  update public.collection_games set position = other_pos where collection_id = cid and game_id = gid;
  update public.collection_games set position = cur       where collection_id = cid and game_id = other_game;
  update public.collections set updated_at = now() where id = cid;
end $$;

grant execute on function public.get_collection(uuid)             to anon, authenticated;
grant execute on function public.list_collections(text, int, int) to anon, authenticated;
revoke all on function public.my_collections(uuid)                from public, anon;
grant execute on function public.my_collections(uuid)             to authenticated;
revoke all on function public.collection_move(uuid, uuid, int)    from public, anon;
grant execute on function public.collection_move(uuid, uuid, int) to authenticated;

-- ---------- 4. Picture storage ----------
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('game-images', 'game-images', true, 5242880,
        array['image/png', 'image/jpeg', 'image/webp', 'image/gif'])
on conflict (id) do nothing;

drop policy if exists "Users upload own pictures" on storage.objects;
drop policy if exists "Users delete own pictures" on storage.objects;
drop policy if exists "Users see own pictures"    on storage.objects;
-- (deleting or replacing a picture also needs this "see your own files" rule, or Postgres quietly deletes nothing)
create policy "Users see own pictures" on storage.objects for select to authenticated
  using (bucket_id = 'game-images' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users upload own pictures" on storage.objects for insert to authenticated
  with check (bucket_id = 'game-images' and (storage.foldername(name))[1] = auth.uid()::text and not public.is_banned(auth.uid()) and public.can_view());
create policy "Users delete own pictures" on storage.objects for delete to authenticated
  using (bucket_id = 'game-images' and (storage.foldername(name))[1] = auth.uid()::text);

-- ---------- 5. Moderation (added in versions 8 and 9) ----------
-- Moderators can see reports, delete any game, and ban or delete players (but not other moderators).

-- Reports: a signed-in player can report a game once
create table if not exists public.reports (
  id          bigint generated always as identity primary key,
  game_id     uuid not null references public.games(id) on delete cascade,
  reporter_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  reason      text not null check (reason in ('inappropriate', 'hateful', 'spam', 'credit', 'broken', 'other')),
  details     text not null default '' check (char_length(details) <= 500),
  created_at  timestamptz not null default now(),
  unique (game_id, reporter_id)
);
create index if not exists reports_game on public.reports (game_id);
alter table public.reports enable row level security;

create or replace function public.reports_before_insert()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  new.created_at := now();
  if (select count(*) from public.reports where reporter_id = new.reporter_id and created_at > now() - interval '1 hour') >= 15 then
    raise exception 'You have sent a lot of reports. Please wait a while before sending more.';
  end if;
  return new;
end $$;
drop trigger if exists reports_before_insert on public.reports;
create trigger reports_before_insert
  before insert on public.reports
  for each row execute function public.reports_before_insert();

drop policy if exists "Players report games"          on public.reports;
drop policy if exists "Players see their own reports"  on public.reports;
drop policy if exists "Moderators see reports"         on public.reports;
create policy "Players report games"         on public.reports for insert to authenticated with check (reporter_id = auth.uid() and not public.is_banned(auth.uid()) and public.can_view());
create policy "Players see their own reports" on public.reports for select to authenticated using (reporter_id = auth.uid());
create policy "Moderators see reports"        on public.reports for select to authenticated using (public.is_moderator());

-- Reported games for the Moderation page (moderators only)
create or replace function public.mod_reports()
returns json language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can see reports.'; end if;
  return coalesce((
    select json_agg(x order by x.last_at desc) from (
      select g.id, g.title, g.image_url, g.image_path, g.is_public, g.owner_id, p.username as owner_name,
             count(r.id) as report_count, max(r.created_at) as last_at,
             json_agg(json_build_object('reason', r.reason, 'details', r.details, 'reporter', rp.username, 'at', r.created_at)
                      order by r.created_at desc) as reports
      from public.reports r
      join public.games g on g.id = r.game_id
      join public.profiles p on p.id = g.owner_id
      left join public.profiles rp on rp.id = r.reporter_id
      group by g.id, p.username
    ) x), '[]'::json);
end $$;

create or replace function public.mod_report_count()
returns int language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_moderator() then return 0; end if;
  return (select count(distinct game_id) from public.reports);
end $$;

-- Keep a game, clear its reports
create or replace function public.mod_dismiss_reports(gid uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  delete from public.reports where game_id = gid;
end $$;

-- Delete any game (its scores and reports go with it). Gives back the picture's address so it can be removed too.
create or replace function public.mod_delete_game(gid uuid)
returns text language plpgsql security definer set search_path = public as $$
declare
  path text;
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  delete from public.games where id = gid returning image_path into path;
  if not found then raise exception 'That game was already deleted.'; end if;
  return path;
end $$;

-- Find players by name (empty search = everyone who is banned)
create or replace function public.mod_find_players(q text)
returns json language plpgsql stable security definer set search_path = public as $$
declare
  term text := lower(trim(coalesce(q, '')));
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  return coalesce((select json_agg(x) from (
    select p.id, p.username, p.created_at,
           (select count(*) from public.games g where g.owner_id = p.id) as games,
           (b.user_id is not null) as banned, b.reason as ban_reason, b.banned_at,
           exists (select 1 from public.moderators m where m.user_id = p.id) as is_mod,
           exists (select 1 from public.members mb where mb.user_id = p.id) as is_member
    from public.profiles p left join public.bans b on b.user_id = p.id
    where (term = '' and b.user_id is not null) or (term <> '' and strpos(lower(p.username), term) > 0)
    order by (lower(p.username) = term) desc, b.banned_at desc nulls last, lower(p.username)
    limit 30
  ) x), '[]'::json);
end $$;

-- The Players list on the Moderation page (version 25): everyone, A to Z,
-- optionally narrowed by a name and by kind: all, banned, waiting (no invite code yet) or mods
create or replace function public.mod_list_players(q text, kind text)
returns json language plpgsql stable security definer set search_path = public as $$
declare
  term text := lower(trim(coalesce(q, '')));
  k    text := coalesce(nullif(kind, ''), 'all');
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  return (with x as (
    select p.id, p.username, p.created_at,
           (select count(*) from public.games g where g.owner_id = p.id) as games,
           (b.user_id is not null) as banned, b.reason as ban_reason, b.banned_at,
           exists (select 1 from public.moderators m where m.user_id = p.id) as is_mod,
           exists (select 1 from public.members mb where mb.user_id = p.id) as is_member
    from public.profiles p left join public.bans b on b.user_id = p.id
    where (term = '' or strpos(lower(p.username), term) > 0)
  ), f as (
    select * from x
    where k = 'all'
       or (k = 'banned' and banned)
       or (k = 'mods' and is_mod)
       or (k = 'waiting' and not is_member and not is_mod)
  )
  select json_build_object(
    'total', (select count(*) from f),
    'everyone', (select count(*) from public.profiles),
    'rows', coalesce((select json_agg(r) from (
        select * from f order by (lower(username) = term) desc, lower(username) limit 1000) r), '[]'::json)));
end $$;

-- Ban / unban a player
create or replace function public.mod_ban(uid uuid, reason text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  if uid = auth.uid() then raise exception 'You can''t ban yourself.'; end if;
  if exists (select 1 from public.moderators where user_id = uid) then
    raise exception 'Moderators can''t be banned. Remove them as a moderator in Supabase first.';
  end if;
  if not exists (select 1 from public.profiles where id = uid) then raise exception 'That player no longer exists.'; end if;
  insert into public.bans (user_id, reason) values (uid, left(coalesce(trim(reason), ''), 300))
  on conflict (user_id) do update set reason = excluded.reason;
end $$;

create or replace function public.mod_unban(uid uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  delete from public.bans where user_id = uid;
end $$;

-- Delete a player's account with all their games, scores and reports.
-- Gives back their games' picture addresses so the website can remove the pictures too.
create or replace function public.mod_delete_player(uid uuid)
returns text[] language plpgsql security definer set search_path = public as $$
declare
  paths text[];
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  if uid = auth.uid() then raise exception 'To delete your own account, use your account page.'; end if;
  if exists (select 1 from public.moderators where user_id = uid) then
    raise exception 'Moderators can''t be deleted here. Remove them as a moderator in Supabase first.';
  end if;
  select coalesce(array_agg(image_path) filter (where image_path is not null), '{}') into paths
  from public.games where owner_id = uid;
  delete from auth.users where id = uid;
  if not found then raise exception 'That player was already deleted.'; end if;
  return paths;
end $$;

revoke all on function public.mod_find_players(text)  from public, anon;
revoke all on function public.mod_list_players(text, text) from public, anon;
revoke all on function public.mod_ban(uuid, text)     from public, anon;
revoke all on function public.mod_unban(uuid)         from public, anon;
revoke all on function public.mod_delete_player(uuid) from public, anon;
grant execute on function public.mod_find_players(text)  to authenticated;
grant execute on function public.mod_list_players(text, text) to authenticated;
grant execute on function public.mod_ban(uuid, text)     to authenticated;
grant execute on function public.mod_unban(uuid)         to authenticated;
grant execute on function public.mod_delete_player(uuid) to authenticated;

revoke all on function public.mod_reports()             from public, anon;
revoke all on function public.mod_report_count()        from public, anon;
revoke all on function public.mod_dismiss_reports(uuid) from public, anon;
revoke all on function public.mod_delete_game(uuid)     from public, anon;
grant execute on function public.mod_reports()             to authenticated;
grant execute on function public.mod_report_count()        to authenticated;
grant execute on function public.mod_dismiss_reports(uuid) to authenticated;
grant execute on function public.mod_delete_game(uuid)     to authenticated;

-- Moderators can remove the picture of a game they delete
drop policy if exists "Moderators see pictures"    on storage.objects;
drop policy if exists "Moderators delete pictures" on storage.objects;
create policy "Moderators see pictures" on storage.objects for select to authenticated
  using (bucket_id = 'game-images' and public.is_moderator());
create policy "Moderators delete pictures" on storage.objects for delete to authenticated
  using (bucket_id = 'game-images' and public.is_moderator());

-- ---------- 6. Let the website reach these tables ----------
-- (the security rules above still decide what each visitor may do)
grant usage on schema public to anon, authenticated;
grant select on public.profiles to anon, authenticated;
grant update (username) on public.profiles to authenticated;
grant select on public.games to anon, authenticated;
grant insert, update, delete on public.games to authenticated;
grant select on public.scores to anon, authenticated;
grant insert on public.scores to authenticated;
grant select, insert on public.reports to authenticated;
grant select on public.bans to authenticated;
grant select on public.collections to anon, authenticated;
grant insert, update, delete on public.collections to authenticated;
grant select, insert, delete on public.collection_games to authenticated;
grant usage, select on all sequences in schema public to authenticated;

-- Done! You should see "Success. No rows returned".

-- =====================================================================
--  Make yourself a moderator (do this once, AFTER you've made an account on your site)
--  Copy the 3 lines below into a NEW query, remove the "-- " at the start of each line,
--  put your account's email between the quote marks, and click Run.
-- =====================================================================
-- insert into public.moderators (user_id)
-- select id from auth.users where lower(email) = lower('your-email@example.com')
-- on conflict do nothing;
