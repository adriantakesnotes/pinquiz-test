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
    -- (version 26: each player's own collection limit, 100 unless a moderator changes it; see 7a)
    if to_regprocedure('public.content_limit(uuid,text)') is null then
      if (select count(*) from public.collections where owner_id = new.owner_id) >= 100 then
        raise exception 'You can have up to 100 collections.';
      end if;
    elsif public.content_limit(new.owner_id, 'collections') is not null
          and (select count(*) from public.collections where owner_id = new.owner_id) >= public.content_limit(new.owner_id, 'collections') then
      raise exception 'You can have up to % collection%.', to_char(public.content_limit(new.owner_id, 'collections'), 'FM999,999,990'),
        case when public.content_limit(new.owner_id, 'collections') = 1 then '' else 's' end;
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

-- =====================================================================
--  7. Flashcards (added in version 26)
--  Everything below is NEW: new tables and new actions with new names.
--  Nothing from version 25 is changed, so the undo kit keeps working.
-- =====================================================================

-- ---------- 7a. Picture space: a limit per player, set on the Moderation page ----------
create table if not exists public.site_extras (
  id                 int primary key default 1 check (id = 1),
  default_storage_mb int not null default 50   check (default_storage_mb between 0 and 100000),
  site_storage_mb    int not null default 1024 check (site_storage_mb between 1 and 10000000)
);
alter table public.site_extras enable row level security;   -- no rules = only the actions below can use it
insert into public.site_extras (id) values (1) on conflict (id) do nothing;

-- A player's own limit (no row = the default; limit_mb empty = no limit)
create table if not exists public.storage_limits (
  user_id  uuid primary key references public.profiles(id) on delete cascade,
  limit_mb int check (limit_mb is null or limit_mb between 0 and 100000),
  set_at   timestamptz not null default now()
);
alter table public.storage_limits enable row level security;

-- How many bytes of pictures a player has stored (everything in their own picture folder)
create or replace function public.storage_used(uid uuid)
returns bigint language sql stable security definer set search_path = public, storage as $$
  select coalesce(sum(coalesce((o.metadata->>'size')::bigint, 0)), 0)::bigint
  from storage.objects o
  where o.bucket_id = 'game-images' and (storage.foldername(o.name))[1] = uid::text;
$$;
-- A player's limit in bytes (empty = no limit). Moderators have none, unless a moderator gives them one.
create or replace function public.storage_limit_bytes(uid uuid)
returns bigint language sql stable security definer set search_path = public as $$
  select case
    when exists (select 1 from public.storage_limits l where l.user_id = uid)
      then (select l.limit_mb::bigint * 1048576 from public.storage_limits l where l.user_id = uid)
    when exists (select 1 from public.moderators m where m.user_id = uid) then null
    else (select e.default_storage_mb::bigint * 1048576 from public.site_extras e where e.id = 1)
  end;
$$;
revoke all on function public.storage_used(uuid)        from public, anon, authenticated;
revoke all on function public.storage_limit_bytes(uuid) from public, anon, authenticated;

-- May the logged-in player upload another picture? (yes, while they're under their limit)
create or replace function public.storage_upload_ok()
returns boolean language sql stable security definer set search_path = public as $$
  select auth.uid() is not null
     and (public.storage_limit_bytes(auth.uid()) is null
          or public.storage_used(auth.uid()) < public.storage_limit_bytes(auth.uid()));
$$;
revoke all on function public.storage_upload_ok() from public, anon;
grant execute on function public.storage_upload_ok() to authenticated;

-- An extra rule on picture uploads: players who are at their limit can't upload more.
-- ("restrictive" = it must pass as well as the normal upload rule)
drop policy if exists "Picture space limit" on storage.objects;
create policy "Picture space limit" on storage.objects as restrictive for insert to authenticated
  with check (bucket_id <> 'game-images' or public.storage_upload_ok());

-- The logged-in player's own usage (shown on their account page and before uploading)
create or replace function public.my_storage()
returns json language sql stable security definer set search_path = public, storage as $$
  select case when auth.uid() is null then null else json_build_object(
    'used',  public.storage_used(auth.uid()),
    'files', (select count(*) from storage.objects o where o.bucket_id = 'game-images' and (storage.foldername(o.name))[1] = auth.uid()::text),
    'limit', public.storage_limit_bytes(auth.uid())) end;
$$;
revoke all on function public.my_storage() from public, anon;
grant execute on function public.my_storage() to authenticated;

-- Moderators: the storage meter, and every player's usage and limit
create or replace function public.mod_storage()
returns json language plpgsql stable security definer set search_path = public, storage as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  return (with files as (
      select (storage.foldername(o.name))[1] as folder, coalesce((o.metadata->>'size')::bigint, 0) as size
      from storage.objects o where o.bucket_id = 'game-images'
    ), per as (
      select folder, sum(size)::bigint as used, count(*) as files from files group by folder
    )
    select json_build_object(
      'used',  (select coalesce(sum(size), 0)::bigint from files),
      'files', (select count(*) from files),
      'default_mb', (select default_storage_mb from public.site_extras where id = 1),
      'site_mb',    (select site_storage_mb from public.site_extras where id = 1),
      'leftover',   (select coalesce(sum(used), 0)::bigint from per where not exists (select 1 from public.profiles p where p.id::text = per.folder)),
      'players', coalesce((select json_agg(x) from (
          select p.id, coalesce(per.used, 0) as used, coalesce(per.files, 0) as files,
                 exists (select 1 from public.moderators m where m.user_id = p.id) as is_mod,
                 case when l.user_id is null then 'default' when l.limit_mb is null then 'none' else 'limit' end as mode,
                 l.limit_mb, public.storage_limit_bytes(p.id) as limit_bytes,
                 (select count(*) from public.decks d where d.owner_id = p.id and d.parent_id is null) as decks
          from public.profiles p
          left join per on per.folder = p.id::text
          left join public.storage_limits l on l.user_id = p.id) x), '[]'::json)));
end $$;

-- Moderators: set one player's limit. mode = 'default' (use the default), 'limit' (mb), or 'none' (no limit)
create or replace function public.mod_set_storage_limit(uid uuid, mode text, mb int)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  if not exists (select 1 from public.profiles where id = uid) then raise exception 'That player no longer exists.'; end if;
  if mode = 'default' then
    delete from public.storage_limits where user_id = uid;
  elsif mode = 'none' then
    insert into public.storage_limits (user_id, limit_mb) values (uid, null)
    on conflict (user_id) do update set limit_mb = null, set_at = now();
  elsif mode = 'limit' then
    if mb is null or mb < 0 or mb > 100000 then raise exception 'Please choose a limit between 0 and 100000 MB.'; end if;
    insert into public.storage_limits (user_id, limit_mb) values (uid, mb)
    on conflict (user_id) do update set limit_mb = excluded.limit_mb, set_at = now();
  else
    raise exception 'Unknown limit setting.';
  end if;
end $$;

-- Moderators: the default limit for everyone, and how big the site's whole picture storage is
create or replace function public.mod_set_storage_defaults(default_mb int, site_mb int)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  if default_mb is null or default_mb < 0 or default_mb > 100000 then raise exception 'Please choose a default between 0 and 100000 MB.'; end if;
  if site_mb is null or site_mb < 1 or site_mb > 10000000 then raise exception 'Please enter your storage size in MB (1 GB = 1024 MB).'; end if;
  update public.site_extras set default_storage_mb = default_mb, site_storage_mb = site_mb where id = 1;
end $$;
revoke all on function public.mod_storage()                           from public, anon;
revoke all on function public.mod_set_storage_limit(uuid, text, int)  from public, anon;
revoke all on function public.mod_set_storage_defaults(int, int)      from public, anon;
grant execute on function public.mod_storage()                          to authenticated;
grant execute on function public.mod_set_storage_limit(uuid, text, int) to authenticated;
grant execute on function public.mod_set_storage_defaults(int, int)     to authenticated;

-- (version 26) Card, deck and collection limits, set on the Moderation page like picture space. Moderators have no limit,
-- unless a moderator gives one (to anyone, themselves included).
alter table public.site_extras add column if not exists default_card_limit int not null default 20000 check (default_card_limit between 0 and 1000000);
alter table public.site_extras add column if not exists default_deck_limit int not null default 300   check (default_deck_limit between 0 and 10000);
alter table public.site_extras add column if not exists default_collection_limit int not null default 100 check (default_collection_limit between 0 and 10000);
create table if not exists public.content_limits (
  user_id  uuid not null references public.profiles(id) on delete cascade,
  kind     text not null,
  limit_n  int check (limit_n is null or limit_n between 0 and 1000000),   -- empty = no limit
  set_at   timestamptz not null default now(),
  primary key (user_id, kind)
);
alter table public.content_limits drop constraint if exists content_limits_kind_check;
alter table public.content_limits add constraint content_limits_kind_check check (kind in ('cards', 'decks', 'collections'));
alter table public.content_limits enable row level security;   -- no rules = only the actions below can use it
-- A player's card or deck limit (empty = no limit)
create or replace function public.content_limit(uid uuid, k text)
returns int language sql stable security definer set search_path = public as $$
  select case
    when exists (select 1 from public.content_limits l where l.user_id = uid and l.kind = k)
      then (select l.limit_n from public.content_limits l where l.user_id = uid and l.kind = k)
    when exists (select 1 from public.moderators m where m.user_id = uid) then null
    else (select case k when 'cards' then e.default_card_limit when 'decks' then e.default_deck_limit else e.default_collection_limit end from public.site_extras e where e.id = 1)
  end;
$$;
revoke all on function public.content_limit(uuid, text) from public, anon, authenticated;

-- The logged-in player's own cards, decks and collections against their limits (for their account page)
create or replace function public.my_limits()
returns json language plpgsql stable security definer set search_path = public as $$
begin
  if auth.uid() is null then return null; end if;
  return json_build_object(
    'cards', json_build_object('used', (select count(*) from public.deck_cards where owner_id = auth.uid()), 'limit', public.content_limit(auth.uid(), 'cards')),
    'decks', json_build_object('used', (select count(*) from public.decks where owner_id = auth.uid()), 'limit', public.content_limit(auth.uid(), 'decks')),
    'collections', json_build_object('used', (select count(*) from public.collections where owner_id = auth.uid()), 'limit', public.content_limit(auth.uid(), 'collections')),
    'main_deck_cards', 10000);
end $$;
revoke all on function public.my_limits() from public, anon;
grant execute on function public.my_limits() to authenticated;

-- Moderators: every player's cards and decks, their limits, and the defaults
create or replace function public.mod_content_limits()
returns json language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  return json_build_object(
    'default_cards', (select default_card_limit from public.site_extras where id = 1),
    'default_decks', (select default_deck_limit from public.site_extras where id = 1),
    'default_collections', (select default_collection_limit from public.site_extras where id = 1),
    'players', coalesce((select json_agg(x) from (
        select p.id,
               (select count(*) from public.deck_cards c where c.owner_id = p.id) as cards,
               (select count(*) from public.decks d where d.owner_id = p.id) as decks,
               coalesce((select case when l.limit_n is null then 'none' else 'limit' end from public.content_limits l where l.user_id = p.id and l.kind = 'cards'), 'default') as cards_mode,
               (select l.limit_n from public.content_limits l where l.user_id = p.id and l.kind = 'cards') as cards_set,
               public.content_limit(p.id, 'cards') as cards_limit,
               coalesce((select case when l.limit_n is null then 'none' else 'limit' end from public.content_limits l where l.user_id = p.id and l.kind = 'decks'), 'default') as decks_mode,
               (select l.limit_n from public.content_limits l where l.user_id = p.id and l.kind = 'decks') as decks_set,
               public.content_limit(p.id, 'decks') as decks_limit,
               (select count(*) from public.collections co where co.owner_id = p.id) as collections,
               coalesce((select case when l.limit_n is null then 'none' else 'limit' end from public.content_limits l where l.user_id = p.id and l.kind = 'collections'), 'default') as collections_mode,
               (select l.limit_n from public.content_limits l where l.user_id = p.id and l.kind = 'collections') as collections_set,
               public.content_limit(p.id, 'collections') as collections_limit
        from public.profiles p) x), '[]'::json));
end $$;
-- Moderators: one player's card or deck limit. mode = 'default', 'limit' (n) or 'none'
create or replace function public.mod_set_content_limit(uid uuid, k text, mode text, n int)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  if k is null or k not in ('cards', 'decks', 'collections') then raise exception 'Unknown limit.'; end if;
  if not exists (select 1 from public.profiles where id = uid) then raise exception 'That player no longer exists.'; end if;
  if mode = 'default' then
    delete from public.content_limits where user_id = uid and kind = k;
  elsif mode = 'none' then
    insert into public.content_limits (user_id, kind, limit_n) values (uid, k, null)
    on conflict (user_id, kind) do update set limit_n = null, set_at = now();
  elsif mode = 'limit' then
    if n is null or n < 0 or n > (case k when 'cards' then 1000000 else 10000 end) then
      raise exception 'Please choose a limit between 0 and %.', case k when 'cards' then '1,000,000 cards' when 'decks' then '10,000 decks' else '10,000 collections' end;
    end if;
    insert into public.content_limits (user_id, kind, limit_n) values (uid, k, n)
    on conflict (user_id, kind) do update set limit_n = excluded.limit_n, set_at = now();
  else
    raise exception 'Unknown limit setting.';
  end if;
end $$;
-- Moderators: the default card, deck and collection limits for everyone
drop function if exists public.mod_set_content_defaults(int, int);   -- (an early version 26 test had only cards and decks)
create or replace function public.mod_set_content_defaults(cards int, decks int, colls int)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  if cards is null or cards < 0 or cards > 1000000 then raise exception 'Please choose a default between 0 and 1,000,000 cards.'; end if;
  if decks is null or decks < 0 or decks > 10000 then raise exception 'Please choose a default between 0 and 10,000 decks.'; end if;
  if colls is null or colls < 0 or colls > 10000 then raise exception 'Please choose a default between 0 and 10,000 collections.'; end if;
  update public.site_extras set default_card_limit = cards, default_deck_limit = decks, default_collection_limit = colls where id = 1;
end $$;
revoke all on function public.mod_content_limits()                       from public, anon;
revoke all on function public.mod_set_content_limit(uuid, text, text, int) from public, anon;
revoke all on function public.mod_set_content_defaults(int, int, int)    from public, anon;
grant execute on function public.mod_content_limits()                      to authenticated;
grant execute on function public.mod_set_content_limit(uuid, text, text, int) to authenticated;
grant execute on function public.mod_set_content_defaults(int, int, int)   to authenticated;

-- ---------- 7b. Decks (with subdecks) ----------
create table if not exists public.decks (
  id            uuid primary key default gen_random_uuid(),
  owner_id      uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  parent_id     uuid references public.decks(id) on delete cascade,     -- empty = a main deck
  root_id       uuid references public.decks(id) on delete cascade,     -- the main deck at the top (itself for a main deck)
  title         text not null check (char_length(trim(title)) between 1 and 120),
  description   text not null default '' check (char_length(description) <= 1000),
  category      text not null default 'Other' check (char_length(category) <= 40),
  visibility    text not null default 'public' check (visibility in ('public', 'unlisted', 'private')),
  front_lang    text not null default '' check (char_length(front_lang) <= 20),
  back_lang     text not null default '' check (char_length(back_lang) <= 20),
  position      int  not null default 0,
  credit_name   text check (char_length(credit_name) <= 120),
  credit_url    text check (char_length(credit_url) <= 500),
  source_url    text check (char_length(source_url) <= 500),
  source_site   text check (char_length(source_site) <= 120),
  credit_locked boolean not null default false,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now()
);
-- (version 26) who could see a deck before it was combined into another one, to offer it again when it's taken back out
alter table public.decks add column if not exists moved_from_vis text check (moved_from_vis in ('public', 'unlisted', 'private'));
create index if not exists decks_owner  on public.decks (owner_id);
create index if not exists decks_root   on public.decks (root_id);
create index if not exists decks_parent on public.decks (parent_id);
create index if not exists decks_listed on public.decks (visibility, created_at desc) where parent_id is null;
alter table public.decks enable row level security;

-- the cards ("notes" in Anki): one note can make several study cards (reversed, cloze blanks, picture boxes)
create table if not exists public.deck_cards (
  id          uuid primary key default gen_random_uuid(),
  deck_id     uuid not null references public.decks(id) on delete cascade,
  root_id     uuid references public.decks(id) on delete cascade,
  owner_id    uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  kind        text not null default 'basic' check (kind in ('basic', 'reversed', 'cloze', 'occlusion')),
  front       text not null default '' check (char_length(front) <= 3000),
  back        text not null default '' check (char_length(back) <= 3000),
  hint        text not null default '' check (char_length(hint) <= 500),
  tags        text[] not null default '{}' check (cardinality(tags) <= 20),
  image_url   text check (char_length(image_url) <= 2000),
  image_path  text check (char_length(image_path) <= 300),
  img_w       int,
  img_h       int,
  back_image_url  text check (char_length(back_image_url) <= 2000),   -- a second picture, shown with the answer
  back_image_path text check (char_length(back_image_path) <= 300),
  back_img_w  int,
  back_img_h  int,
  occl        jsonb not null default '{}'::jsonb check (octet_length(occl::text) <= 60000),
  n_cards     int not null default 1,
  position    int not null default 0,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create index if not exists deck_cards_deck  on public.deck_cards (deck_id, position);
create index if not exists deck_cards_root  on public.deck_cards (root_id);
create index if not exists deck_cards_owner on public.deck_cards (owner_id);
-- (for anyone who installed an early copy of this section: add the answer-picture columns)
alter table public.deck_cards add column if not exists back_image_url  text check (char_length(back_image_url) <= 2000);
alter table public.deck_cards add column if not exists back_image_path text check (char_length(back_image_path) <= 300);
alter table public.deck_cards add column if not exists back_img_w int;
alter table public.deck_cards add column if not exists back_img_h int;
create index if not exists deck_cards_image on public.deck_cards (image_path) where image_path is not null;
create index if not exists deck_cards_back_image on public.deck_cards (back_image_path) where back_image_path is not null;
alter table public.deck_cards enable row level security;

-- Can this visitor open the deck by its link? (public and unlisted: anyone who can see the site; private: only its owner)
create or replace function public.deck_root_visible(rid uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.decks d where d.id = rid and d.parent_id is null and (
    d.owner_id = auth.uid()
    or (d.visibility <> 'private' and public.can_view() and (not public.is_banned(d.owner_id) or public.is_moderator()))));
$$;
-- Is the deck listed for everyone? (public, creator not banned)
create or replace function public.deck_root_listed(rid uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.decks d where d.id = rid and d.visibility = 'public' and not public.is_banned(d.owner_id) and public.can_view());
$$;
create or replace function public.owns_deck(did uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.decks where id = did and owner_id = auth.uid());
$$;
grant execute on function public.deck_root_visible(uuid) to anon, authenticated;
grant execute on function public.deck_root_listed(uuid)  to anon, authenticated;
grant execute on function public.owns_deck(uuid)         to anon, authenticated;

-- How many study cards a note makes
create or replace function public.note_card_count(kind text, front text, occl jsonb)
returns int language sql immutable set search_path = public as $$
  select case kind
    when 'reversed' then 2
    when 'cloze' then (select count(distinct m[1])::int from regexp_matches(coalesce(front, ''), '\{\{c(\d+)::', 'g') as m)
    when 'occlusion' then (select count(distinct coalesce(nullif(s->>'group', ''), s->>'id'))::int
                           from jsonb_array_elements(case when jsonb_typeof(occl->'shapes') = 'array' then occl->'shapes' else '[]'::jsonb end) s)
    else 1 end;
$$;

-- Keep decks honest: owner, dates, credits; subdecks belong to their main deck and share its visibility
create or replace function public.decks_before_write()
returns trigger language plpgsql security definer set search_path = public as $$
declare
  p public.decks;
  depth int;
  lim int;
begin
  if tg_op = 'UPDATE' then
    new.id := old.id; new.owner_id := old.owner_id; new.created_at := old.created_at;
    -- a deck only changes place through the Combine / Move actions in 7j (they switch this on for themselves)
    if coalesce(current_setting('pinquiz.deck_move', true), '') <> 'on' then
      new.parent_id := old.parent_id; new.root_id := old.root_id; new.moved_from_vis := old.moved_from_vis;
    end if;
    if old.credit_locked then
      new.credit_name := old.credit_name; new.credit_url := old.credit_url;
      new.source_url := old.source_url; new.source_site := old.source_site; new.credit_locked := true;
    end if;
  else
    new.created_at := now();
    lim := public.content_limit(new.owner_id, 'decks');
    if lim is not null and (select count(*) from public.decks where owner_id = new.owner_id) >= lim then
      raise exception 'You can have up to % deck% (subdecks count too).', to_char(lim, 'FM999,999,990'), case when lim = 1 then '' else 's' end;
    end if;
    if new.parent_id is not null then
      select * into p from public.decks where id = new.parent_id;
      if not found or p.owner_id <> new.owner_id then raise exception 'You can only add subdecks to your own decks.'; end if;
      with recursive up as (
        select d.id, d.parent_id, 1 as n from public.decks d where d.id = new.parent_id
        union all
        select d.id, d.parent_id, up.n + 1 from public.decks d join up on d.id = up.parent_id where up.n < 10
      ) select max(n) into depth from up;
      if depth >= 5 then raise exception 'Subdecks can go up to 5 levels deep.'; end if;
      new.root_id := p.root_id;
    else
      new.root_id := new.id;
    end if;
  end if;
  if new.parent_id is not null then
    select visibility into new.visibility from public.decks where id = new.root_id;
  end if;
  new.title := trim(new.title);
  new.updated_at := now();
  return new;
end $$;
drop trigger if exists decks_before_write on public.decks;
create trigger decks_before_write before insert or update on public.decks
  for each row execute function public.decks_before_write();

-- Changing a main deck's visibility changes its subdecks too
create or replace function public.decks_after_update()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if new.parent_id is null and new.visibility is distinct from old.visibility then
    update public.decks set visibility = new.visibility where root_id = new.id and id <> new.id;
  end if;
  return null;
end $$;
drop trigger if exists decks_after_update on public.decks;
create trigger decks_after_update after update on public.decks
  for each row execute function public.decks_after_update();

-- Keep cards honest: they belong to the deck's owner, at most 2,000 per deck, 10,000 per main deck (with its subdecks)
-- and the player's own card limit (see 7a), and only move within the same main deck
create or replace function public.deck_cards_before_write()
returns trigger language plpgsql security definer set search_path = public as $$
declare
  d public.decks;
  od public.decks;
begin
  select * into d from public.decks where id = new.deck_id;
  if not found then raise exception 'Deck not found.'; end if;
  if tg_op = 'UPDATE' then
    new.id := old.id; new.owner_id := old.owner_id; new.created_at := old.created_at;
    if new.deck_id <> old.deck_id then
      select * into od from public.decks where id = old.deck_id;
      if d.root_id is distinct from od.root_id or d.owner_id <> old.owner_id then
        raise exception 'Cards can only move between subdecks of the same deck.';
      end if;
      if (select count(*) from public.deck_cards where deck_id = new.deck_id) >= 2000 then
        raise exception 'A deck can hold up to 2,000 cards. Make a subdeck for more.';
      end if;
      new.position := coalesce((select max(position) + 1 from public.deck_cards where deck_id = new.deck_id), 0);
    end if;
  else
    new.created_at := now();
    if d.owner_id <> new.owner_id then raise exception 'You can only add cards to your own decks.'; end if;
    -- (Combine checks all the limits once before it starts, so it skips these per-card counts)
    if coalesce(current_setting('pinquiz.deck_move', true), '') <> 'on' then
      if (select count(*) from public.deck_cards where deck_id = new.deck_id) >= 2000 then
        raise exception 'A deck can hold up to 2,000 cards. Make a subdeck for more.';
      end if;
      if (select count(*) from public.deck_cards where root_id = d.root_id) >= 10000 then
        raise exception 'A main deck can hold up to 10,000 cards, counting its subdecks.';
      end if;
      if public.content_limit(new.owner_id, 'cards') is not null
         and (select count(*) from public.deck_cards where owner_id = new.owner_id) >= public.content_limit(new.owner_id, 'cards') then
        raise exception 'You can have up to % card% across all your decks.', to_char(public.content_limit(new.owner_id, 'cards'), 'FM999,999,990'),
          case when public.content_limit(new.owner_id, 'cards') = 1 then '' else 's' end;
      end if;
    end if;
    new.position := coalesce((select max(position) + 1 from public.deck_cards where deck_id = new.deck_id), 0);
  end if;
  new.root_id := d.root_id;
  new.tags := coalesce((select array_agg(distinct lower(left(trim(t), 40))) from unnest(new.tags) t where trim(t) <> ''), '{}');
  new.n_cards := public.note_card_count(new.kind, new.front, new.occl);
  new.updated_at := now();
  return new;
end $$;
drop trigger if exists deck_cards_before_write on public.deck_cards;
create trigger deck_cards_before_write before insert or update on public.deck_cards
  for each row execute function public.deck_cards_before_write();

drop policy if exists "Listed decks are visible"  on public.decks;
drop policy if exists "Owners see their decks"     on public.decks;
drop policy if exists "Players make decks"         on public.decks;
drop policy if exists "Owners change their decks"  on public.decks;
drop policy if exists "Owners delete their decks"  on public.decks;
create policy "Listed decks are visible" on public.decks for select using (public.deck_root_listed(root_id));
create policy "Owners see their decks"   on public.decks for select using (owner_id = auth.uid());
create policy "Players make decks"       on public.decks for insert to authenticated
  with check (owner_id = auth.uid() and not public.is_banned(auth.uid()) and public.can_view());
create policy "Owners change their decks" on public.decks for update to authenticated
  using (owner_id = auth.uid()) with check (owner_id = auth.uid() and not public.is_banned(auth.uid()) and public.can_view());
create policy "Owners delete their decks" on public.decks for delete to authenticated using (owner_id = auth.uid());

drop policy if exists "Listed cards are visible"  on public.deck_cards;
drop policy if exists "Owners see their cards"     on public.deck_cards;
drop policy if exists "Owners add cards"           on public.deck_cards;
drop policy if exists "Owners change their cards"  on public.deck_cards;
drop policy if exists "Owners delete their cards"  on public.deck_cards;
create policy "Listed cards are visible" on public.deck_cards for select using (public.deck_root_listed(root_id));
create policy "Owners see their cards"   on public.deck_cards for select using (owner_id = auth.uid());
create policy "Owners add cards"         on public.deck_cards for insert to authenticated
  with check (owner_id = auth.uid() and public.owns_deck(deck_id) and not public.is_banned(auth.uid()) and public.can_view());
create policy "Owners change their cards" on public.deck_cards for update to authenticated
  using (owner_id = auth.uid()) with check (owner_id = auth.uid() and public.owns_deck(deck_id) and not public.is_banned(auth.uid()) and public.can_view());
create policy "Owners delete their cards" on public.deck_cards for delete to authenticated using (owner_id = auth.uid());

-- ---------- 7c. Study progress (each player's own spaced-repetition schedule) ----------
create table if not exists public.study_progress (
  user_id     uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  card_key    text not null check (char_length(card_key) <= 300),   -- n:<card id>:<which side/blank/box>  or  g:<game id>:<dot name>
  note_id     uuid references public.deck_cards(id) on delete cascade,
  deck_id     uuid references public.decks(id) on delete cascade,     -- the main deck
  game_id     uuid references public.games(id) on delete cascade,     -- or the image quiz
  state       smallint not null default 0 check (state between 0 and 3),   -- 0 new, 1 learning, 2 review, 3 relearning
  due         timestamptz,
  stability   double precision,
  difficulty  double precision,
  step        smallint not null default 0,
  reps        int not null default 0,
  lapses      int not null default 0,
  last_review timestamptz,
  suspended   boolean not null default false,
  buried_day  date,
  flag        smallint not null default 0 check (flag between 0 and 7),
  leech       boolean not null default false,
  updated_at  timestamptz not null default now(),
  primary key (user_id, card_key)
);
create index if not exists study_progress_deck on public.study_progress (deck_id, user_id);
create index if not exists study_progress_game on public.study_progress (game_id, user_id);
create index if not exists study_progress_note on public.study_progress (note_id);
alter table public.study_progress enable row level security;

create table if not exists public.study_log (
  id          bigint generated always as identity primary key,
  user_id     uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  card_key    text not null,
  note_id     uuid references public.deck_cards(id) on delete set null,
  deck_id     uuid references public.decks(id) on delete cascade,
  game_id     uuid references public.games(id) on delete cascade,
  rating      smallint not null check (rating between 1 and 4),
  prev_state  smallint not null default 0,
  duration_ms int not null default 0,
  reviewed_at timestamptz not null default now(),
  prev        jsonb      -- the card as it was before this answer, so "Undo" can put it back
);
create index if not exists study_log_user on public.study_log (user_id, reviewed_at);
create index if not exists study_log_deck on public.study_log (deck_id, user_id, reviewed_at);
alter table public.study_log enable row level security;

create table if not exists public.study_settings (
  user_id uuid not null references public.profiles(id) on delete cascade,
  scope   text not null check (char_length(scope) <= 80),   -- d:<deck id>, g:<game id> or 'default'
  data    jsonb not null default '{}'::jsonb check (octet_length(data::text) <= 4000),
  primary key (user_id, scope)
);
alter table public.study_settings enable row level security;

drop policy if exists "Players see their progress" on public.study_progress;
drop policy if exists "Players see their log"      on public.study_log;
drop policy if exists "Players see their settings" on public.study_settings;
create policy "Players see their progress" on public.study_progress for select to authenticated using (user_id = auth.uid());
create policy "Players see their log"      on public.study_log      for select to authenticated using (user_id = auth.uid());
create policy "Players see their settings" on public.study_settings for select to authenticated using (user_id = auth.uid());

-- A safe time zone name (falls back to UTC)
create or replace function public.study_zone(tz text)
returns text language sql stable set search_path = public as $$
  select case when tz is not null and exists (select 1 from pg_timezone_names where name = tz) then tz else 'UTC' end;
$$;

-- Everything the study screen needs: the player's progress in a deck (or image quiz), today's counts, and their study days
create or replace function public.study_state(scope_deck uuid, scope_game uuid, tz text)
returns json language plpgsql stable security definer set search_path = public as $$
declare
  me   uuid := auth.uid();
  z    text := public.study_zone(tz);
  day0 timestamptz;
  rid  uuid;
begin
  if me is null or not public.can_view() then return null; end if;
  -- a study day starts at 4 in the morning (like Anki), so late-night studying counts for the day before
  day0 := (date_trunc('day', (now() at time zone z) - interval '4 hours') + interval '4 hours') at time zone z;
  if scope_deck is not null then select root_id into rid from public.decks where id = scope_deck; end if;
  if rid is null and scope_game is null then return null; end if;
  return json_build_object(
    'tz', z, 'day_start', day0, 'now', now(),
    'progress', coalesce((select json_agg(sp) from public.study_progress sp
                          where sp.user_id = me and ((rid is not null and sp.deck_id = rid) or (scope_game is not null and sp.game_id = scope_game))), '[]'::json),
    'today', coalesce((select json_agg(json_build_object('k', l.card_key, 'r', l.rating, 's', l.prev_state, 'n', l.note_id) order by l.id)
                       from public.study_log l
                       where l.user_id = me and l.reviewed_at >= day0
                         and ((rid is not null and l.deck_id = rid) or (scope_game is not null and l.game_id = scope_game))), '[]'::json),
    'month', (select json_build_object('reviews', count(*) filter (where l.prev_state = 2), 'again', count(*) filter (where l.prev_state = 2 and l.rating = 1), 'all', count(*))
              from public.study_log l
              where l.user_id = me and l.reviewed_at > now() - interval '30 days'
                and ((rid is not null and l.deck_id = rid) or (scope_game is not null and l.game_id = scope_game))),
    'days', coalesce((select json_agg(json_build_object('d', x.d, 'n', x.n) order by x.d) from (
                select ((l.reviewed_at at time zone z) - interval '4 hours')::date as d, count(*) as n
                from public.study_log l where l.user_id = me and l.reviewed_at > now() - interval '400 days'
                group by 1) x), '[]'::json),
    'settings', (select s.data from public.study_settings s where s.user_id = me
                 and s.scope = case when rid is not null then 'd:' || rid::text else 'g:' || scope_game::text end),
    'defaults', (select s.data from public.study_settings s where s.user_id = me and s.scope = 'default'));
end $$;

-- Save one card's progress (and, when the player answered it, remember the answer so it can be undone)
create or replace function public.study_save(p jsonb, rating int, duration_ms int)
returns bigint language plpgsql security definer set search_path = public as $$
declare
  me  uuid := auth.uid();
  k   text := p->>'card_key';
  nid uuid;
  gid uuid;
  rid uuid;
  old public.study_progress;
  lid bigint;
begin
  if me is null then raise exception 'Please log in first.'; end if;
  if not public.can_view() then raise exception 'This site is private.'; end if;
  if k is null or char_length(k) > 300 then raise exception 'That card could not be saved.'; end if;
  nid := nullif(p->>'note_id', '')::uuid;
  gid := nullif(p->>'game_id', '')::uuid;
  if nid is not null then
    select root_id into rid from public.deck_cards where id = nid;
    if rid is null or not public.deck_root_visible(rid) then raise exception 'That card isn''t available any more.'; end if;
    if k not like 'n:' || nid::text || ':%' then raise exception 'That card could not be saved.'; end if;
    gid := null;
  elsif gid is not null then
    if not exists (select 1 from public.games g where g.id = gid and (not public.is_banned(g.owner_id) or g.owner_id = me)) then
      raise exception 'That game isn''t available any more.';
    end if;
    if k not like 'g:' || gid::text || ':%' then raise exception 'That card could not be saved.'; end if;
  else
    raise exception 'That card could not be saved.';
  end if;
  if rating is not null and (rating < 1 or rating > 4) then raise exception 'That answer could not be saved.'; end if;
  select * into old from public.study_progress where user_id = me and card_key = k;
  insert into public.study_progress as sp (user_id, card_key, note_id, deck_id, game_id, state, due, stability, difficulty,
      step, reps, lapses, last_review, suspended, buried_day, flag, leech, updated_at)
  values (me, k, nid, rid, gid,
      least(greatest(coalesce((p->>'state')::int, 0), 0), 3), nullif(p->>'due', '')::timestamptz,
      nullif(p->>'stability', '')::float8, nullif(p->>'difficulty', '')::float8,
      least(greatest(coalesce((p->>'step')::int, 0), 0), 100), greatest(coalesce((p->>'reps')::int, 0), 0), greatest(coalesce((p->>'lapses')::int, 0), 0),
      nullif(p->>'last_review', '')::timestamptz, coalesce((p->>'suspended')::boolean, false), nullif(p->>'buried_day', '')::date,
      least(greatest(coalesce((p->>'flag')::int, 0), 0), 7), coalesce((p->>'leech')::boolean, false), now())
  on conflict (user_id, card_key) do update set
      state = excluded.state, due = excluded.due, stability = excluded.stability, difficulty = excluded.difficulty,
      step = excluded.step, reps = excluded.reps, lapses = excluded.lapses, last_review = excluded.last_review,
      suspended = excluded.suspended, buried_day = excluded.buried_day, flag = excluded.flag, leech = excluded.leech,
      note_id = excluded.note_id, deck_id = excluded.deck_id, game_id = excluded.game_id, updated_at = now();
  if rating is not null then
    insert into public.study_log (user_id, card_key, note_id, deck_id, game_id, rating, prev_state, duration_ms, prev)
    values (me, k, nid, rid, gid, rating, coalesce(old.state, 0), least(greatest(coalesce(duration_ms, 0), 0), 3600000),
            case when old.user_id is null then null else to_jsonb(old) end)
    returning id into lid;
  end if;
  return lid;
end $$;

-- Undo an answer: put the card back the way it was
create or replace function public.study_undo(log_id bigint)
returns boolean language plpgsql security definer set search_path = public as $$
declare
  l public.study_log;
begin
  if auth.uid() is null then raise exception 'Please log in first.'; end if;
  select * into l from public.study_log where id = log_id and user_id = auth.uid();
  if not found then return false; end if;
  delete from public.study_progress where user_id = auth.uid() and card_key = l.card_key;
  if l.prev is not null then
    begin
      insert into public.study_progress select * from jsonb_populate_record(null::public.study_progress, l.prev);
    exception when others then null;   -- the card was deleted meanwhile: nothing to put back
    end;
  end if;
  delete from public.study_log where id = log_id;
  return true;
end $$;

-- A player's study settings for one deck (or 'default')
create or replace function public.study_settings_save(scope text, data jsonb)
returns void language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then raise exception 'Please log in first.'; end if;
  if scope is null or scope !~ '^(default|d:[0-9a-f-]{36}|g:[0-9a-f-]{36})$' then raise exception 'Unknown settings.'; end if;
  if data is null or jsonb_typeof(data) <> 'object' or octet_length(data::text) > 4000 then raise exception 'Those settings are too big.'; end if;
  -- (named in full, because this action's inputs are called "scope" and "data" like the table's columns)
  insert into public.study_settings as st (user_id, scope, data) values (auth.uid(), study_settings_save.scope, study_settings_save.data)
  on conflict on constraint study_settings_pkey do update set data = excluded.data;
end $$;

-- Start a deck over: forget the player's own progress in it
create or replace function public.study_reset(scope_deck uuid, scope_game uuid)
returns void language plpgsql security definer set search_path = public as $$
declare
  rid uuid;
begin
  if auth.uid() is null then raise exception 'Please log in first.'; end if;
  if scope_deck is not null then select root_id into rid from public.decks where id = scope_deck; end if;
  delete from public.study_progress where user_id = auth.uid() and ((rid is not null and deck_id = rid) or (scope_game is not null and game_id = scope_game));
  delete from public.study_log      where user_id = auth.uid() and ((rid is not null and deck_id = rid) or (scope_game is not null and game_id = scope_game));
end $$;

revoke all on function public.study_state(uuid, uuid, text)        from public, anon;
revoke all on function public.study_save(jsonb, int, int)          from public, anon;
revoke all on function public.study_undo(bigint)                   from public, anon;
revoke all on function public.study_settings_save(text, jsonb)     from public, anon;
revoke all on function public.study_reset(uuid, uuid)              from public, anon;
grant execute on function public.study_state(uuid, uuid, text)     to authenticated;
grant execute on function public.study_save(jsonb, int, int)       to authenticated;
grant execute on function public.study_undo(bigint)                to authenticated;
grant execute on function public.study_settings_save(text, jsonb)  to authenticated;
grant execute on function public.study_reset(uuid, uuid)          to authenticated;

-- The Study page: every deck and image quiz the player studies (or made), with how many cards are due today
create or replace function public.study_overview(tz text)
returns json language plpgsql stable security definer set search_path = public as $$
declare
  me   uuid := auth.uid();
  z    text := public.study_zone(tz);
  day0 timestamptz;
  day1 timestamptz;
  today date;
begin
  if me is null or not public.can_view() then return null; end if;
  day0 := (date_trunc('day', (now() at time zone z) - interval '4 hours') + interval '4 hours') at time zone z;
  day1 := day0 + interval '1 day';
  today := ((now() at time zone z) - interval '4 hours')::date;
  return json_build_object(
    'day_start', day0, 'now', now(),
    'days', coalesce((select json_agg(json_build_object('d', x.d, 'n', x.n) order by x.d) from (
                select ((l.reviewed_at at time zone z) - interval '4 hours')::date as d, count(*) as n
                from public.study_log l where l.user_id = me and l.reviewed_at > now() - interval '400 days'
                group by 1) x), '[]'::json),
    'decks', coalesce((select json_agg(x order by x.last desc nulls last, x.title) from (
        select d.id, d.title, d.visibility, d.owner_id, p.username as owner_name,
               (select coalesce(sum(n.n_cards), 0) from public.deck_cards n where n.root_id = d.id)::int as total,
               (select n.image_url from public.deck_cards n where n.root_id = d.id and n.image_url is not null order by n.position limit 1) as cover,
               count(sp.card_key) filter (where sp.state = 2 and sp.due < day1 and not sp.suspended and (sp.buried_day is null or sp.buried_day < today))::int as due,
               count(sp.card_key) filter (where sp.state in (1, 3) and not sp.suspended and (sp.buried_day is null or sp.buried_day < today))::int as learning,
               count(sp.card_key) filter (where sp.state > 0 or sp.suspended)::int as started,
               count(sp.card_key) filter (where sp.state = 2 and not sp.suspended and (sp.buried_day is null or sp.buried_day < today) and (sp.last_review is null or sp.last_review < day0))::int as reviewable,
               (select s.data from public.study_settings s where s.user_id = me and s.scope = 'd:' || d.id::text) as settings,
               (select count(*) from public.study_log l where l.user_id = me and l.deck_id = d.id and l.reviewed_at >= day0 and l.prev_state = 0)::int as new_today,
               max(sp.updated_at) as last, d.id as scope_id, false as entry, d.due_date
        from public.decks d
        join public.profiles p on p.id = d.owner_id
        left join public.study_progress sp on sp.deck_id = d.id and sp.user_id = me
        where d.parent_id is null and public.deck_root_visible(d.id) and not public.deck_hidden_for(me, d.id)
          and (d.owner_id = me or exists (select 1 from public.study_progress q where q.user_id = me and q.deck_id = d.id)
               -- (version 26) or the player set their own due date on it, even before studying it
               or exists (select 1 from public.study_settings s where s.user_id = me and s.scope = 'd:' || d.id::text and coalesce(s.data->>'due', '') <> ''))
        group by d.id, p.username
        union all
        -- (version 26) a deck the player uses inside a main deck that's hidden from them: just that deck
        select e.id, e.title, d.visibility, d.owner_id, p.username,
               (select coalesce(sum(n.n_cards), 0) from public.deck_cards n where n.deck_id in (select public.deck_subtree(e.id)))::int,
               (select n.image_url from public.deck_cards n where n.deck_id in (select public.deck_subtree(e.id)) and n.image_url is not null order by n.position limit 1),
               count(sp.card_key) filter (where sp.state = 2 and sp.due < day1 and not sp.suspended and (sp.buried_day is null or sp.buried_day < today))::int,
               count(sp.card_key) filter (where sp.state in (1, 3) and not sp.suspended and (sp.buried_day is null or sp.buried_day < today))::int,
               count(sp.card_key) filter (where sp.state > 0 or sp.suspended)::int,
               count(sp.card_key) filter (where sp.state = 2 and not sp.suspended and (sp.buried_day is null or sp.buried_day < today) and (sp.last_review is null or sp.last_review < day0))::int,
               (select s.data from public.study_settings s where s.user_id = me and s.scope = 'd:' || d.id::text),
               (select count(*) from public.study_log l where l.user_id = me and l.deck_id = d.id and l.reviewed_at >= day0 and l.prev_state = 0
                  and l.note_id in (select c.id from public.deck_cards c where c.deck_id in (select public.deck_subtree(e.id))))::int,
               max(sp.updated_at), d.id, true, d.due_date
        from public.deck_entries en
        join public.decks e on e.id = en.deck_id
        join public.decks d on d.id = e.root_id
        join public.profiles p on p.id = d.owner_id
        left join public.study_progress sp on sp.deck_id = d.id and sp.user_id = me
          and sp.note_id in (select c.id from public.deck_cards c where c.deck_id in (select public.deck_subtree(e.id)))
        where en.user_id = me and e.id <> d.id and public.deck_hidden_for(me, d.id) and public.deck_root_visible(d.id)
        group by e.id, d.id, p.username) x), '[]'::json),
    'games', coalesce((select json_agg(x order by x.last desc) from (
        select g.id, g.title, g.image_url, p.username as owner_name,
               count(*) filter (where sp.state = 2 and sp.due < day1 and not sp.suspended and (sp.buried_day is null or sp.buried_day < today))::int as due,
               count(*) filter (where sp.state in (1, 3) and not sp.suspended and (sp.buried_day is null or sp.buried_day < today))::int as learning,
               count(*) filter (where sp.state > 0 or sp.suspended)::int as started,
               count(*) filter (where sp.state = 2 and not sp.suspended and (sp.buried_day is null or sp.buried_day < today) and (sp.last_review is null or sp.last_review < day0))::int as reviewable,
               (select s.data from public.study_settings s where s.user_id = me and s.scope = 'g:' || g.id::text) as settings,
               (select count(*) from public.study_log l where l.user_id = me and l.game_id = g.id and l.reviewed_at >= day0 and l.prev_state = 0)::int as new_today,
               max(sp.updated_at) as last
        from public.study_progress sp
        join public.games g on g.id = sp.game_id
        join public.profiles p on p.id = g.owner_id
        where sp.user_id = me and (not public.is_banned(g.owner_id) or g.owner_id = me)
        group by g.id, p.username) x), '[]'::json),
    'defaults', (select s.data from public.study_settings s where s.user_id = me and s.scope = 'default'));
end $$;
revoke all on function public.study_overview(text) from public, anon;
grant execute on function public.study_overview(text) to authenticated;

-- ---------- 7d. Reading decks ----------
-- One deck by its link: the whole main deck (all subdecks and cards), or nothing if this visitor can't see it
create or replace function public.get_deck(did uuid)
returns json language plpgsql volatile security definer set search_path = public as $$
declare
  rid uuid;
  ent uuid;
begin
  select root_id into rid from public.decks where id = did;
  if rid is null or not public.deck_root_visible(rid) then return null; end if;
  -- (version 26) a player who only has a deck inside this main deck (it isn't public) sees just that deck, as if it
  -- were a main deck. A link to any other part of the main deck shows them all of it, from then on.
  if public.deck_hidden_for(auth.uid(), rid) then
    ent := public.deck_entry_for(auth.uid(), rid, did);
    if ent is null then
      delete from public.deck_entries en using public.decks e where en.user_id = auth.uid() and e.id = en.deck_id and e.root_id = rid;
    else
      return json_build_object(
        'id', did, 'root_id', ent, 'scope_id', rid, 'partial', true, 'root_due', (select due_date from public.decks where id = rid),
        'decks', (select coalesce(jsonb_agg(to_jsonb(d) || jsonb_build_object('owner_name', p.username, 'root_id', ent,
                      'parent_id', case when d.id = ent then null else d.parent_id end) order by d.position, d.created_at), '[]'::jsonb)
                  from public.decks d join public.profiles p on p.id = d.owner_id where d.id in (select public.deck_subtree(ent))),
        'notes', (select coalesce(json_agg(n order by n.position, n.created_at), '[]'::json) from public.deck_cards n
                  where n.deck_id in (select public.deck_subtree(ent))),
        'studiers', (select count(distinct sp.user_id) from public.study_progress sp where sp.deck_id = rid),
        'banned', (select public.is_banned(owner_id) from public.decks where id = rid));
    end if;
  end if;
  return json_build_object(
    'id', did, 'root_id', rid,
    'decks', (select coalesce(json_agg(x order by x.position, x.created_at), '[]'::json) from (
                select d.*, p.username as owner_name from public.decks d join public.profiles p on p.id = d.owner_id where d.root_id = rid) x),
    'notes', (select coalesce(json_agg(n order by n.position, n.created_at), '[]'::json) from public.deck_cards n where n.root_id = rid),
    'studiers', (select count(distinct sp.user_id) from public.study_progress sp where sp.deck_id = rid),
    'banned', (select public.is_banned(owner_id) from public.decks where id = rid));
end $$;

-- Main decks for Browse (public ones) or for a profile / My games (owner = that player)
create or replace function public.list_decks(q text, cat text, sort text, owner uuid, lim int, off int)
returns json language sql stable security definer set search_path = public as $$
  select coalesce(json_agg(y), '[]'::json) from (
    select x.* from (
      select d.id, d.title, d.description, d.category, d.visibility, d.owner_id, p.username as owner_name,
             d.created_at, d.updated_at, d.credit_name, d.front_lang, d.back_lang,
             (select coalesce(sum(n.n_cards), 0) from public.deck_cards n where n.root_id = d.id)::int as card_count,
             (select count(*) from public.deck_cards n where n.root_id = d.id)::int as note_count,
             (select count(*) from public.decks s where s.root_id = d.id and s.id <> d.id)::int as subdeck_count,
             (select count(distinct sp.user_id) from public.study_progress sp where sp.deck_id = d.id)::int as studiers,
             (select n.image_url from public.deck_cards n where n.root_id = d.id and n.image_url is not null order by n.position limit 1) as cover
      from public.decks d join public.profiles p on p.id = d.owner_id
      where d.parent_id is null and public.can_view()
        and (case when owner is null then d.visibility = 'public' and not public.is_banned(d.owner_id)
                  else d.owner_id = owner and (d.owner_id = auth.uid() or (d.visibility = 'public' and not public.is_banned(d.owner_id))) end)
        and (coalesce(trim(q), '') = '' or strpos(lower(d.title), lower(trim(q))) > 0)
        and (coalesce(cat, '') = '' or d.category = cat)
    ) x
    order by case when sort = 'az' then lower(x.title) end asc,
             case when sort = 'popular' then x.studiers end desc,
             x.created_at desc
    limit least(greatest(coalesce(lim, 24), 1), 1000) offset greatest(coalesce(off, 0), 0)
  ) y;
$$;
grant execute on function public.get_deck(uuid) to anon, authenticated;
grant execute on function public.list_decks(text, text, text, uuid, int, int) to anon, authenticated;

-- Copy a deck (with its subdecks and cards) into my own decks. The pictures are shared, not copied, to save space.
create or replace function public.copy_deck(did uuid, site_url text)
returns uuid language plpgsql security definer set search_path = public as $$
declare
  me   uuid := auth.uid();
  r    public.decks;
  m    jsonb := '{}'::jsonb;
  x    record;
  nid  uuid;
  root uuid;
begin
  if me is null then raise exception 'Please log in first.'; end if;
  if public.is_banned(me) then raise exception 'Your account is banned, so you can''t do that.'; end if;
  if not public.can_view() then raise exception 'This site is private.'; end if;
  select rd.* into r from public.decks d join public.decks rd on rd.id = d.root_id where d.id = did;
  if not found or not public.deck_root_visible(r.id) then raise exception 'That deck isn''t available.'; end if;
  if public.deck_hidden_for(me, r.id) then   -- (version 26) they only have part of this main deck: copy that part
    select * into r from public.decks where id = coalesce(public.deck_entry_for(me, r.id, did), r.id);
  end if;
  for x in
    with recursive t as (
      select d.*, 0 as lvl from public.decks d where d.id = r.id
      union all
      select d.*, t.lvl + 1 from public.decks d join t on d.parent_id = t.id where t.lvl < 10
    ) select * from t order by lvl, position, created_at
  loop
    insert into public.decks (owner_id, parent_id, title, description, category, visibility, front_lang, back_lang, position,
                              credit_name, credit_url, source_url, source_site, credit_locked)
    values (me, case when x.id = r.id then null else (m->>x.parent_id::text)::uuid end,
            x.title, x.description, x.category, 'private', x.front_lang, x.back_lang, x.position,
            case when x.id <> r.id then null when r.credit_locked or r.credit_name is not null then r.credit_name
                 else (select username from public.profiles where id = r.owner_id) end,
            case when x.id <> r.id then null when r.credit_locked or r.credit_name is not null then r.credit_url
                 else left(coalesce(site_url, '') || '#/deck/' || r.id::text, 500) end,
            case when x.id <> r.id then null when r.credit_locked or r.credit_name is not null then r.source_url
                 else left(coalesce(site_url, '') || '#/deck/' || r.id::text, 500) end,
            case when x.id <> r.id then null when r.credit_locked or r.credit_name is not null then r.source_site else 'this site' end,
            x.id = r.id)
    returning id into nid;
    m := m || jsonb_build_object(x.id::text, nid);
    if x.id = r.id then root := nid; end if;
    insert into public.deck_cards (deck_id, owner_id, kind, front, back, hint, tags, image_url, image_path, img_w, img_h, back_image_url, back_image_path, back_img_w, back_img_h, occl)
    select nid, me, c.kind, c.front, c.back, c.hint, c.tags, c.image_url, c.image_path, c.img_w, c.img_h, c.back_image_url, c.back_image_path, c.back_img_w, c.back_img_h, c.occl
    from public.deck_cards c where c.deck_id = x.id order by c.position, c.created_at;
  end loop;
  return root;
end $$;
revoke all on function public.copy_deck(uuid, text) from public, anon;
grant execute on function public.copy_deck(uuid, text) to authenticated;

-- Is a picture still used by any game or flashcard? (copies of a game share the original's one picture)
create or replace function public.picture_in_use(p text, except_owner uuid default null)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.games g
                 where (g.image_path = p or g.image_url like '%/game-images/' || p)
                   and (except_owner is null or g.owner_id <> except_owner))
      or exists (select 1 from public.deck_cards c
                 where (c.image_path = p or c.image_url like '%/game-images/' || p or c.back_image_path = p or c.back_image_url like '%/game-images/' || p)
                   and (except_owner is null or c.owner_id <> except_owner));
$$;
revoke all on function public.picture_in_use(text, uuid) from public, anon;
grant execute on function public.picture_in_use(text, uuid) to authenticated;

-- Which of these pictures does nothing use any more? (so they can be removed to free space)
-- Your own can go straight away. A shared one (in someone else's folder) can go once nothing uses it
-- and it is over an hour old, so a picture that's still being uploaded is never touched.
create or replace function public.unused_pictures(paths text[])
returns text[] language sql stable security definer set search_path = public, storage as $$
  select coalesce(array_agg(p), '{}') from unnest(coalesce(paths, '{}')) p
  where auth.uid() is not null
    and not public.picture_in_use(p)
    and (split_part(p, '/', 1) = auth.uid()::text or public.is_moderator()
         or exists (select 1 from storage.objects o where o.bucket_id = 'game-images' and o.name = p and o.created_at < now() - interval '1 hour'));
$$;
revoke all on function public.unused_pictures(text[]) from public, anon;
grant execute on function public.unused_pictures(text[]) to authenticated;

-- Pictures in a player's folder that nobody else's games or decks use (removed when the account is deleted)
create or replace function public.pictures_to_remove(uid uuid)
returns text[] language plpgsql stable security definer set search_path = public, storage as $$
begin
  if auth.uid() is null or (uid <> auth.uid() and not public.is_moderator()) then raise exception 'Only moderators can do that.'; end if;
  return coalesce((select array_agg(o.name) from storage.objects o
    where o.bucket_id = 'game-images' and (storage.foldername(o.name))[1] = uid::text
      and not public.picture_in_use(o.name, uid)), '{}');
end $$;
revoke all on function public.pictures_to_remove(uuid) from public, anon;
grant execute on function public.pictures_to_remove(uuid) to authenticated;

-- Moderators: every picture nothing uses any more (older than an hour), to free up space
create or replace function public.mod_unused_pictures()
returns text[] language plpgsql stable security definer set search_path = public, storage as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  return coalesce((select array_agg(o.name) from storage.objects o
    where o.bucket_id = 'game-images' and o.created_at < now() - interval '1 hour'
      and not public.picture_in_use(o.name)), '{}');
end $$;
revoke all on function public.mod_unused_pictures() from public, anon;
grant execute on function public.mod_unused_pictures() to authenticated;

-- Your own pictures nothing uses any more (over an hour old), tidied away when you open your account page
create or replace function public.my_unused_pictures()
returns text[] language sql stable security definer set search_path = public, storage as $$
  select coalesce(array_agg(o.name), '{}') from storage.objects o
  where auth.uid() is not null and o.bucket_id = 'game-images' and (storage.foldername(o.name))[1] = auth.uid()::text
    and o.created_at < now() - interval '1 hour' and not public.picture_in_use(o.name);
$$;
revoke all on function public.my_unused_pictures() from public, anon;
grant execute on function public.my_unused_pictures() to authenticated;

-- A shared picture lives in the folder of whoever uploaded it. When the last game or card using it
-- is deleted (by anyone), that person may remove it. Only pictures nothing uses, over an hour old.
drop policy if exists "Remove pictures nothing uses" on storage.objects;
create policy "Remove pictures nothing uses" on storage.objects for delete to authenticated
  using (bucket_id = 'game-images' and created_at < now() - interval '1 hour' and not public.picture_in_use(name));
drop policy if exists "See pictures nothing uses" on storage.objects;
create policy "See pictures nothing uses" on storage.objects for select to authenticated
  using (bucket_id = 'game-images' and created_at < now() - interval '1 hour' and not public.picture_in_use(name));

-- ---------- 7e. Decks in collections ----------
create table if not exists public.collection_decks (
  collection_id uuid not null references public.collections(id) on delete cascade,
  deck_id       uuid not null references public.decks(id) on delete cascade,
  position      int  not null default 0,
  added_at      timestamptz not null default now(),
  primary key (collection_id, deck_id)
);
create index if not exists collection_decks_deck on public.collection_decks (deck_id);
alter table public.collection_decks enable row level security;

create or replace function public.collection_decks_before_insert()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from public.decks d where d.id = new.deck_id and d.parent_id is null
                 and (d.owner_id = auth.uid() or (d.visibility <> 'private' and not public.is_banned(d.owner_id)))) then
    raise exception 'That deck can''t be added to a collection.';
  end if;
  if (select count(*) from public.collection_decks where collection_id = new.collection_id) >= 500 then
    raise exception 'A collection can hold up to 500 decks.';
  end if;
  new.position := coalesce((select max(position) + 1 from public.collection_decks where collection_id = new.collection_id), 0);
  new.added_at := now();
  update public.collections set updated_at = now() where id = new.collection_id;
  return new;
end $$;
drop trigger if exists collection_decks_before_insert on public.collection_decks;
create trigger collection_decks_before_insert before insert on public.collection_decks
  for each row execute function public.collection_decks_before_insert();

drop policy if exists "Owners see collection decks"    on public.collection_decks;
drop policy if exists "Owners add collection decks"    on public.collection_decks;
drop policy if exists "Owners remove collection decks" on public.collection_decks;
create policy "Owners see collection decks"    on public.collection_decks for select to authenticated using (public.owns_collection(collection_id));
create policy "Owners add collection decks"    on public.collection_decks for insert to authenticated with check (public.owns_collection(collection_id) and public.can_view());
create policy "Owners remove collection decks" on public.collection_decks for delete to authenticated using (public.owns_collection(collection_id));

-- The decks in a collection this visitor may see (same rules as games: public decks for everyone,
-- unlisted ones for the collection's owner and the deck's creator, private ones only for their creator)
create or replace function public.collection_deck_list(cid uuid)
returns json language sql stable security definer set search_path = public as $$
  select coalesce(json_agg(x order by x.position), '[]'::json) from (
    select d.id, d.title, d.category, d.visibility, d.owner_id, p.username as owner_name, cd.position, d.created_at, d.credit_name,
           (select coalesce(sum(n.n_cards), 0) from public.deck_cards n where n.root_id = d.id)::int as card_count,
           (select count(*) from public.decks s where s.root_id = d.id and s.id <> d.id)::int as subdeck_count,
           (select count(distinct sp.user_id) from public.study_progress sp where sp.deck_id = d.id)::int as studiers,
           (select n.image_url from public.deck_cards n where n.root_id = d.id and n.image_url is not null order by n.position limit 1) as cover
    from public.collection_decks cd
    join public.collections c on c.id = cd.collection_id
    join public.decks d on d.id = cd.deck_id
    join public.profiles p on p.id = d.owner_id
    where cd.collection_id = cid
      and ((c.is_public and not public.is_banned(c.owner_id) and public.can_view()) or c.owner_id = auth.uid() or public.is_moderator())
      and (d.visibility = 'public' or d.owner_id = auth.uid() or (d.visibility = 'unlisted' and (c.owner_id = auth.uid() or public.is_moderator())))
      and (not public.is_banned(d.owner_id) or d.owner_id = auth.uid() or public.is_moderator())
  ) x;
$$;
-- How many decks each collection shows to this visitor (for the collection cards)
create or replace function public.collection_deck_counts(cids uuid[])
returns json language sql stable security definer set search_path = public as $$
  select coalesce(json_agg(json_build_object('id', c.id, 'decks', (select json_array_length(public.collection_deck_list(c.id))))), '[]'::json)
  from public.collections c where c.id = any(coalesce(cids, '{}'));
$$;
-- Which of my collections already hold this deck
create or replace function public.my_deck_collections(did uuid)
returns json language sql stable security definer set search_path = public as $$
  select coalesce(json_agg(cd.collection_id), '[]'::json)
  from public.collection_decks cd join public.collections c on c.id = cd.collection_id
  where cd.deck_id = did and c.owner_id = auth.uid();
$$;
-- Move a deck up (-1) or down (+1) in a collection
create or replace function public.collection_deck_move(cid uuid, did uuid, dir int)
returns void language plpgsql security definer set search_path = public as $$
declare
  cur int; other_deck uuid; other_pos int;
begin
  if not public.owns_collection(cid) then raise exception 'You can only change your own collections.'; end if;
  select position into cur from public.collection_decks where collection_id = cid and deck_id = did;
  if not found then return; end if;
  if dir < 0 then
    select deck_id, position into other_deck, other_pos from public.collection_decks where collection_id = cid and position < cur order by position desc limit 1;
  else
    select deck_id, position into other_deck, other_pos from public.collection_decks where collection_id = cid and position > cur order by position asc limit 1;
  end if;
  if other_deck is null then return; end if;
  update public.collection_decks set position = other_pos where collection_id = cid and deck_id = did;
  update public.collection_decks set position = cur       where collection_id = cid and deck_id = other_deck;
  update public.collections set updated_at = now() where id = cid;
end $$;
grant execute on function public.collection_deck_list(uuid)     to anon, authenticated;
grant execute on function public.collection_deck_counts(uuid[]) to anon, authenticated;
revoke all on function public.my_deck_collections(uuid)              from public, anon;
revoke all on function public.collection_deck_move(uuid, uuid, int)  from public, anon;
grant execute on function public.my_deck_collections(uuid)             to authenticated;
grant execute on function public.collection_deck_move(uuid, uuid, int) to authenticated;

-- ---------- 7f. Reporting decks, and moderation ----------
create table if not exists public.deck_reports (
  id          bigint generated always as identity primary key,
  deck_id     uuid not null references public.decks(id) on delete cascade,
  reporter_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  reason      text not null check (reason in ('inappropriate', 'hateful', 'spam', 'credit', 'broken', 'other')),
  details     text not null default '' check (char_length(details) <= 500),
  created_at  timestamptz not null default now(),
  unique (deck_id, reporter_id)
);
create index if not exists deck_reports_deck on public.deck_reports (deck_id);
alter table public.deck_reports enable row level security;

create or replace function public.deck_reports_before_insert()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  new.created_at := now();
  if (select count(*) from public.reports where reporter_id = new.reporter_id and created_at > now() - interval '1 hour')
   + (select count(*) from public.deck_reports where reporter_id = new.reporter_id and created_at > now() - interval '1 hour') >= 15 then
    raise exception 'You have sent a lot of reports. Please wait a while before sending more.';
  end if;
  if not exists (select 1 from public.decks d where d.id = new.deck_id and d.parent_id is null and public.deck_root_visible(d.id)) then
    raise exception 'Deck not found';
  end if;
  return new;
end $$;
drop trigger if exists deck_reports_before_insert on public.deck_reports;
create trigger deck_reports_before_insert before insert on public.deck_reports
  for each row execute function public.deck_reports_before_insert();

drop policy if exists "Players report decks"              on public.deck_reports;
drop policy if exists "Players see their own deck reports" on public.deck_reports;
drop policy if exists "Moderators see deck reports"       on public.deck_reports;
create policy "Players report decks" on public.deck_reports for insert to authenticated
  with check (reporter_id = auth.uid() and not public.is_banned(auth.uid()) and public.can_view());
create policy "Players see their own deck reports" on public.deck_reports for select to authenticated using (reporter_id = auth.uid());
create policy "Moderators see deck reports"       on public.deck_reports for select to authenticated using (public.is_moderator());

create or replace function public.mod_deck_reports()
returns json language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can see reports.'; end if;
  return coalesce((
    select json_agg(x order by x.last_at desc) from (
      select d.id, d.title, d.visibility, d.owner_id, p.username as owner_name,
             (select n.image_url from public.deck_cards n where n.root_id = d.id and n.image_url is not null order by n.position limit 1) as cover,
             count(r.id) as report_count, max(r.created_at) as last_at,
             json_agg(json_build_object('reason', r.reason, 'details', r.details, 'reporter', rp.username, 'at', r.created_at)
                      order by r.created_at desc) as reports
      from public.deck_reports r
      join public.decks d on d.id = r.deck_id
      join public.profiles p on p.id = d.owner_id
      left join public.profiles rp on rp.id = r.reporter_id
      group by d.id, p.username
    ) x), '[]'::json);
end $$;
create or replace function public.mod_deck_report_count()
returns int language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_moderator() then return 0; end if;
  return (select count(distinct deck_id) from public.deck_reports);
end $$;
create or replace function public.mod_dismiss_deck_reports(did uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  delete from public.deck_reports where deck_id = did;
end $$;
-- Delete any deck (with its subdecks, cards and reports). Gives back the pictures nothing else uses, so they can be removed too.
create or replace function public.mod_delete_deck(did uuid)
returns text[] language plpgsql security definer set search_path = public as $$
declare
  paths text[];
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that.'; end if;
  with recursive t as (
    select id from public.decks where id = did
    union all
    select d.id from public.decks d join t on d.parent_id = t.id
  ) select coalesce(array_agg(distinct x.p) filter (where x.p is not null), '{}') into paths
    from public.deck_cards c cross join lateral (values (c.image_path), (c.back_image_path)) x(p) where c.deck_id in (select id from t);
  delete from public.decks where id = did;
  if not found then raise exception 'That deck was already deleted.'; end if;
  return coalesce((select array_agg(p) from unnest(paths) p where not public.picture_in_use(p)), '{}');
end $$;
revoke all on function public.mod_deck_reports()              from public, anon;
revoke all on function public.mod_deck_report_count()         from public, anon;
revoke all on function public.mod_dismiss_deck_reports(uuid)  from public, anon;
revoke all on function public.mod_delete_deck(uuid)           from public, anon;
grant execute on function public.mod_deck_reports()             to authenticated;
grant execute on function public.mod_deck_report_count()        to authenticated;
grant execute on function public.mod_dismiss_deck_reports(uuid) to authenticated;
grant execute on function public.mod_delete_deck(uuid)          to authenticated;

-- ---------- 7g. Let the website reach the new tables ----------
-- (the security rules above still decide what each visitor may do; these are given again on every run,
--  so the flashcards come back after the undo kit locked them away)
grant select on public.decks to anon, authenticated;
grant insert, update, delete on public.decks to authenticated;
grant select on public.deck_cards to anon, authenticated;
grant insert, update, delete on public.deck_cards to authenticated;
grant select on public.study_progress, public.study_log, public.study_settings to authenticated;
grant select, insert, delete on public.collection_decks to authenticated;
grant select, insert on public.deck_reports to authenticated;
grant usage, select on all sequences in schema public to authenticated;

-- ---------- 7h. Star of the day (version 26) ----------
-- Each day the home page shows one public game, picked automatically from the date. Moderators can
-- choose the game for today or plan one for a later day; those choices are kept here (one per day).
create table if not exists public.star_picks (
  day        date primary key,
  game_id    uuid not null references public.games(id) on delete cascade,
  picked_by  uuid default auth.uid() references public.profiles(id) on delete set null,
  picked_at  timestamptz not null default now()
);
create index if not exists star_picks_game on public.star_picks (game_id);
alter table public.star_picks enable row level security;
drop policy if exists "Star picks are visible"  on public.star_picks;
drop policy if exists "Moderators choose stars" on public.star_picks;
create policy "Star picks are visible"  on public.star_picks for select using (public.can_view());
create policy "Moderators choose stars" on public.star_picks for all to authenticated
  using (public.is_moderator()) with check (public.is_moderator());

-- the games the automatic pick goes round: public, with dots, not reported, and not by a banned player
create or replace function public.star_candidates()
returns table (id uuid)
language sql stable security definer set search_path = public as $$
  select g.id from public.games g
  where g.is_public and public.can_view()
    and jsonb_array_length(g.pins) > 0
    and not exists (select 1 from public.bans b where b.user_id = g.owner_id)
    and not exists (select 1 from public.reports r where r.game_id = g.id)
  order by g.created_at, g.id
  limit 5000
$$;
revoke all on function public.star_candidates() from public;
grant execute on function public.star_candidates() to anon, authenticated;

-- the automatic pick is saved the first time someone asks for a day, so it stays the same all day
-- even when games are added, reported or deleted (auto = true marks it as not chosen by a moderator)
alter table public.star_picks add column if not exists auto boolean not null default false;

-- today's star: a moderator's choice, or the saved automatic pick, or a new automatic pick.
-- The new pick is the game that has gone longest without being the star (never-featured games first),
-- so every public game gets a turn before any game comes round again.
create or replace function public.star_of_the_day(p_day date)
returns table (game_id uuid, auto boolean, picked_by_name text)
language plpgsql security definer set search_path = public as $$
declare g uuid;
begin
  if not public.can_view() then return; end if;
  -- players' own dates are at most a day either side of the server's date
  if p_day is null or p_day < current_date - 1 or p_day > current_date + 1 then return; end if;
  -- a saved pick still counts only while its game is public and has dots
  if not exists (select 1 from public.star_picks s join public.games gm on gm.id = s.game_id
                 where s.day = p_day and gm.is_public and jsonb_array_length(gm.pins) > 0) then
    delete from public.star_picks where day = p_day;
    select c.id into g
    from public.star_candidates() c
    join public.games gm on gm.id = c.id
    left join (select sp.game_id, max(sp.day) as last_day from public.star_picks sp group by sp.game_id) l on l.game_id = c.id
    order by l.last_day nulls first, gm.created_at, gm.id
    limit 1;
    if g is null then return; end if;
    insert into public.star_picks (day, game_id, picked_by, auto) values (p_day, g, null, true)
    on conflict (day) do nothing;   -- two visitors at the same moment: the first one's pick wins
  end if;
  return query
    select s.game_id, s.auto, p.username
    from public.star_picks s left join public.profiles p on p.id = s.picked_by
    where s.day = p_day;
end $$;
revoke all on function public.star_of_the_day(date) from public;
grant execute on function public.star_of_the_day(date) to anon, authenticated;

-- (given again on every run, like 7g, so it comes back after the undo kit locked it away)
grant select on public.star_picks to anon, authenticated;
grant insert, update, delete on public.star_picks to authenticated;

-- ---------- 7i. Messages (version 26) ----------
-- Each player who has an account and has been let in has a Messages page: news from the moderators,
-- and their own conversations with the moderators. Replies show to players as "The moderators".
-- Moderators' news (announcements). Players can read them; only moderators write, edit or take them back.
create table if not exists public.site_messages (
  id          uuid primary key default gen_random_uuid(),
  title       text not null check (char_length(btrim(title)) between 1 and 120),
  body        text not null check (char_length(btrim(body)) between 1 and 2000),
  link_url    text check (link_url is null or (char_length(link_url) <= 500 and link_url ~ '^https?://[^[:space:]]+$')),
  link_label  text check (link_label is null or char_length(link_label) <= 40),
  important   boolean not null default false,   -- also pops up once on the home page
  created_by  uuid default auth.uid() references public.profiles(id) on delete set null,
  created_at  timestamptz not null default now(),
  edited_at   timestamptz
);
alter table public.site_messages enable row level security;
drop policy if exists "Members read news"      on public.site_messages;
drop policy if exists "Moderators write news"  on public.site_messages;
create policy "Members read news"     on public.site_messages for select to authenticated using (public.is_member());
create policy "Moderators write news" on public.site_messages for all to authenticated
  using (public.is_moderator()) with check (public.is_moderator());

-- Which messages each player has read, closed the pop-up of, or deleted (so it's the same on every device).
-- msg_key: 'welcome-26' (the built-in welcome card), 'a:<news id>' or 't:<conversation id>'
create table if not exists public.message_states (
  user_id    uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  msg_key    text not null check (char_length(msg_key) <= 60),
  read_at    timestamptz,
  popped_at  timestamptz,
  deleted_at timestamptz,
  primary key (user_id, msg_key)
);
alter table public.message_states enable row level security;
drop policy if exists "Players see their own message states" on public.message_states;
create policy "Players see their own message states" on public.message_states for select to authenticated using (user_id = auth.uid());

-- Conversations between a player and the moderators (as a team). Only reached through the actions below.
create table if not exists public.mod_threads (
  id         uuid primary key default gen_random_uuid(),
  player_id  uuid not null references public.profiles(id) on delete cascade,
  topic      text not null check (char_length(btrim(topic)) between 1 and 100),
  status     text not null default 'open' check (status in ('open', 'done')),
  created_at timestamptz not null default now(),
  last_at    timestamptz not null default now(),
  last_from  text not null default 'player' check (last_from in ('player', 'mod'))
);
create index if not exists mod_threads_player on public.mod_threads (player_id, created_at desc);
create index if not exists mod_threads_last on public.mod_threads (last_at desc);
create table if not exists public.mod_thread_posts (
  id         uuid primary key default gen_random_uuid(),
  thread_id  uuid not null references public.mod_threads(id) on delete cascade,
  author_id  uuid references public.profiles(id) on delete set null,
  from_mod   boolean not null default false,
  body       text not null check (char_length(btrim(body)) between 1 and 1000),
  created_at timestamptz not null default now()
);
create index if not exists mod_thread_posts_thread on public.mod_thread_posts (thread_id, created_at);
-- players moderators have stopped from writing in (they can still read their messages)
create table if not exists public.message_pauses (
  user_id    uuid primary key references public.profiles(id) on delete cascade,
  paused_by  uuid default auth.uid() references public.profiles(id) on delete set null,
  paused_at  timestamptz not null default now()
);
alter table public.mod_threads      enable row level security;
alter table public.mod_thread_posts enable row level security;
alter table public.message_pauses   enable row level security;
drop policy if exists "Moderators see conversations" on public.mod_threads;
drop policy if exists "Moderators see posts"         on public.mod_thread_posts;
drop policy if exists "Moderators see pauses"        on public.message_pauses;
create policy "Moderators see conversations" on public.mod_threads      for select to authenticated using (public.is_moderator());
create policy "Moderators see posts"         on public.mod_thread_posts for select to authenticated using (public.is_moderator());
create policy "Moderators see pauses"        on public.message_pauses   for select to authenticated using (public.is_moderator());

-- Notes to players about decks they use: "now part of another deck", "no longer shared", "on its own again" (see 7j)
create table if not exists public.deck_notices (
  id          uuid primary key default gen_random_uuid(),
  user_id     uuid not null references public.profiles(id) on delete cascade,
  deck_id     uuid references public.decks(id) on delete cascade,      -- the deck that was moved
  main_id     uuid references public.decks(id) on delete set null,     -- the main deck it's now part of
  kind        text not null,
  deck_title  text not null default '' check (char_length(deck_title) <= 120),
  main_title  text not null default '' check (char_length(main_title) <= 130),
  by_name     text not null default '' check (char_length(by_name) <= 40),
  created_at  timestamptz not null default now()
);
alter table public.deck_notices add column if not exists vis text;
alter table public.deck_notices drop constraint if exists deck_notices_kind_check;
alter table public.deck_notices add constraint deck_notices_kind_check check (kind in ('moved', 'unshared', 'own', 'unlisted', 'public', 'due'));
alter table public.deck_notices add column if not exists due date;       -- (7k) a suggested due date: the new date
alter table public.deck_notices add column if not exists due_was date;   -- …and the one before it, if there was one
create index if not exists deck_notices_user on public.deck_notices (user_id, created_at desc);
alter table public.deck_notices enable row level security;
drop policy if exists "Players see their deck notices" on public.deck_notices;
create policy "Players see their deck notices" on public.deck_notices for select to authenticated using (user_id = auth.uid());

-- everything a player's Messages page needs, in one go (nothing for visitors without an account or not let in)
create or replace function public.my_messages()
returns json language sql stable security definer set search_path = public as $$
  select case when auth.uid() is null or not public.is_member() then null else json_build_object(
    'news', coalesce((select json_agg(json_build_object('id', m.id, 'title', m.title, 'body', m.body, 'link_url', m.link_url,
        'link_label', m.link_label, 'important', m.important, 'created_at', m.created_at, 'edited_at', m.edited_at) order by m.created_at desc)
      from public.site_messages m), '[]'::json),
    'threads', coalesce((select json_agg(json_build_object('id', t.id, 'topic', t.topic, 'status', t.status, 'created_at', t.created_at,
        'last_at', t.last_at, 'last_from', t.last_from) order by t.last_at desc)
      from public.mod_threads t where t.player_id = auth.uid()), '[]'::json),
    'notices', coalesce((select json_agg(json_build_object('id', n.id, 'kind', n.kind, 'deck_id', n.deck_id, 'main_id', n.main_id,
        'deck_title', n.deck_title, 'main_title', n.main_title, 'by_name', n.by_name, 'vis', n.vis, 'due', n.due, 'due_was', n.due_was, 'created_at', n.created_at) order by n.created_at desc)
      from (select * from public.deck_notices where user_id = auth.uid() order by created_at desc limit 200) n), '[]'::json),
    'states', coalesce((select json_agg(json_build_object('key', s.msg_key, 'read_at', s.read_at, 'popped_at', s.popped_at, 'deleted_at', s.deleted_at))
      from public.message_states s where s.user_id = auth.uid()), '[]'::json),
    'paused', exists (select 1 from public.message_pauses p where p.user_id = auth.uid()),
    'banned', public.is_banned(auth.uid())) end
$$;

-- mark a message read, its pop-up closed, deleted (hidden for this player), or brought back
create or replace function public.set_message_state(k text, what text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null or not public.is_member() then raise exception 'Log in first~'; end if;
  if k is null or k !~ '^(welcome-[a-z0-9-]{1,20}|a:[0-9a-f-]{36}|t:[0-9a-f-]{36}|n:[0-9a-f-]{36})$' then raise exception 'Unknown message'; end if;
  insert into public.message_states (user_id, msg_key) values (auth.uid(), k) on conflict do nothing;
  update public.message_states set
    read_at    = case when what in ('read', 'popped', 'deleted') then now() when what = 'unread' then null else read_at end,
    popped_at  = case when what in ('popped', 'deleted') then coalesce(popped_at, now()) else popped_at end,
    deleted_at = case when what = 'deleted' then now() when what = 'restore' then null else deleted_at end
  where user_id = auth.uid() and msg_key = k;
end $$;

-- a conversation's messages. Players see replies as "The moderators"; moderators see who wrote each one.
create or replace function public.thread_posts(tid uuid)
returns json language plpgsql stable security definer set search_path = public as $$
declare mod boolean := public.is_moderator(); owner uuid;
begin
  select player_id into owner from public.mod_threads where id = tid;
  if owner is null or auth.uid() is null or not (mod or (owner = auth.uid() and public.is_member())) then return null; end if;
  return coalesce((select json_agg(json_build_object('id', p.id, 'body', p.body, 'created_at', p.created_at, 'from_mod', p.from_mod,
      'author', case when p.from_mod and not mod then null else (select username from public.profiles where id = p.author_id) end) order by p.created_at)
    from public.mod_thread_posts p where p.thread_id = tid), '[]'::json);
end $$;

-- a player writes to the moderators: their own topic and message
create or replace function public.start_mod_thread(p_topic text, p_body text)
returns uuid language plpgsql security definer set search_path = public as $$
declare tid uuid;
begin
  if auth.uid() is null or not public.is_member() then raise exception 'Log in first~'; end if;
  if public.is_moderator() then raise exception 'Moderators read the conversations on the Moderation page~'; end if;
  if exists (select 1 from public.message_pauses where user_id = auth.uid()) then
    raise exception 'The moderators have paused messages from your account. You can still read your messages.'; end if;
  if char_length(btrim(coalesce(p_topic, ''))) = 0 then raise exception 'Give your message a topic first~'; end if;
  if char_length(btrim(p_topic)) > 100 then raise exception 'Please keep the topic under 100 characters~'; end if;
  if char_length(btrim(coalesce(p_body, ''))) = 0 then raise exception 'Write your message first~'; end if;
  if char_length(btrim(p_body)) > 1000 then raise exception 'Please keep your message under 1000 characters~'; end if;
  if (select count(*) from public.mod_threads where player_id = auth.uid() and created_at > now() - interval '1 day') >= 3 then
    raise exception 'You can start up to 3 conversations a day. You can still answer in the ones you have~'; end if;
  if public.is_banned(auth.uid()) and exists (select 1 from public.mod_threads where player_id = auth.uid() and status = 'open') then
    raise exception 'While your account is banned, you can have one open conversation with the moderators at a time.'; end if;
  insert into public.mod_threads (player_id, topic) values (auth.uid(), btrim(p_topic)) returning id into tid;
  insert into public.mod_thread_posts (thread_id, author_id, from_mod, body) values (tid, auth.uid(), false, btrim(p_body));
  insert into public.message_states (user_id, msg_key, read_at) values (auth.uid(), 't:' || tid, now()) on conflict do nothing;
  return tid;
end $$;

-- answer in a conversation (the player who started it, or any moderator)
create or replace function public.reply_mod_thread(tid uuid, p_body text)
returns void language plpgsql security definer set search_path = public as $$
declare t public.mod_threads; mod boolean := public.is_moderator();
begin
  select * into t from public.mod_threads where id = tid;
  if t.id is null or auth.uid() is null then raise exception 'That conversation isn''t here any more'; end if;
  if char_length(btrim(coalesce(p_body, ''))) = 0 then raise exception 'Write your message first~'; end if;
  if char_length(btrim(p_body)) > 1000 then raise exception 'Please keep your message under 1000 characters~'; end if;
  if not mod then
    if t.player_id <> auth.uid() or not public.is_member() then raise exception 'That conversation isn''t here any more'; end if;
    if exists (select 1 from public.message_pauses where user_id = auth.uid()) then
      raise exception 'The moderators have paused messages from your account. You can still read your messages.'; end if;
    if t.status <> 'open' then raise exception 'This conversation is finished. You can start a new one~'; end if;
    if (select count(*) from public.mod_thread_posts p join public.mod_threads m on m.id = p.thread_id
        where m.player_id = auth.uid() and not p.from_mod and p.created_at > now() - interval '1 day') >= 30 then
      raise exception 'That''s a lot of messages for one day~ Please wait for the moderators to answer.'; end if;
  end if;
  insert into public.mod_thread_posts (thread_id, author_id, from_mod, body) values (tid, auth.uid(), mod, btrim(p_body));
  update public.mod_threads set last_at = now(), last_from = case when mod then 'mod' else 'player' end where id = tid;
  if not mod then
    insert into public.message_states (user_id, msg_key, read_at) values (auth.uid(), 't:' || tid, now())
    on conflict (user_id, msg_key) do update set read_at = now();
  end if;
end $$;

-- the moderators' inbox: 'waiting' (the player wrote last), 'open', 'done' or 'all'
create or replace function public.mod_inbox(kind text)
returns json language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that'; end if;
  return coalesce((select json_agg(x order by x.last_at desc) from (
    select t.id, t.topic, t.status, t.created_at, t.last_at, t.last_from, t.player_id, p.username,
           public.is_banned(t.player_id) as banned,
           exists (select 1 from public.message_pauses mp where mp.user_id = t.player_id) as paused,
           (select count(*) from public.mod_thread_posts q where q.thread_id = t.id) as posts,
           (select pr.username from public.mod_thread_posts q join public.profiles pr on pr.id = q.author_id
             where q.thread_id = t.id and q.from_mod order by q.created_at desc limit 1) as last_mod
    from public.mod_threads t left join public.profiles p on p.id = t.player_id
    where case coalesce(kind, 'waiting') when 'waiting' then t.status = 'open' and t.last_from = 'player'
                                         when 'open' then t.status = 'open' when 'done' then t.status = 'done' else true end
    order by t.last_at desc limit 200) x), '[]'::json);
end $$;
create or replace function public.mod_inbox_count()
returns integer language sql stable security definer set search_path = public as $$
  select case when public.is_moderator() then
    (select count(*)::int from public.mod_threads where status = 'open' and last_from = 'player') else 0 end
$$;
create or replace function public.mod_set_thread_status(tid uuid, st text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that'; end if;
  if st not in ('open', 'done') then raise exception 'Unknown status'; end if;
  update public.mod_threads set status = st where id = tid;
end $$;
-- stop a player writing to the moderators, or let them again
create or replace function public.mod_pause_messages(uid uuid, on_off boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_moderator() then raise exception 'Only moderators can do that'; end if;
  if on_off then insert into public.message_pauses (user_id) values (uid) on conflict do nothing;
  else delete from public.message_pauses where user_id = uid; end if;
end $$;

revoke all on function public.my_messages() from public;
revoke all on function public.set_message_state(text, text) from public;
revoke all on function public.thread_posts(uuid) from public;
revoke all on function public.start_mod_thread(text, text) from public;
revoke all on function public.reply_mod_thread(uuid, text) from public;
revoke all on function public.mod_inbox(text) from public;
revoke all on function public.mod_inbox_count() from public;
revoke all on function public.mod_set_thread_status(uuid, text) from public;
revoke all on function public.mod_pause_messages(uuid, boolean) from public;
grant execute on function public.my_messages() to authenticated;
grant execute on function public.set_message_state(text, text) to authenticated;
grant execute on function public.thread_posts(uuid) to authenticated;
grant execute on function public.start_mod_thread(text, text) to authenticated;
grant execute on function public.reply_mod_thread(uuid, text) to authenticated;
grant execute on function public.mod_inbox(text) to authenticated;
grant execute on function public.mod_inbox_count() to authenticated;
grant execute on function public.mod_set_thread_status(uuid, text) to authenticated;
grant execute on function public.mod_pause_messages(uuid, boolean) to authenticated;

-- (given again on every run, like 7g, so it comes back after the undo kit locked it away)
grant select, insert, update, delete on public.site_messages to authenticated;
grant select on public.message_states, public.mod_threads, public.mod_thread_posts, public.message_pauses, public.deck_notices to authenticated;
revoke insert, update, delete on public.message_states, public.mod_threads, public.mod_thread_posts, public.message_pauses, public.deck_notices from anon, authenticated;
revoke all on public.site_messages, public.message_states, public.mod_threads, public.mod_thread_posts, public.message_pauses, public.deck_notices from anon;

-- ---------- 7j. Combining and moving decks (version 26) ----------
-- "Combine into one deck" puts several decks inside a new main deck (copies, or the decks themselves);
-- "Move into another deck" puts one of your decks inside another of yours; "Make it its own deck again" takes it back out.
-- Players who study a moved deck, or keep it in a collection, get a note on their Messages page.
-- Limits: 2,000 cards per deck, 10,000 per main deck (with its subdecks), 5 levels, and each player's own card and deck
-- limits (20,000 and 300 unless a moderator changes them, see 7a).

-- When a deck someone uses goes inside a main deck that isn't public, they keep that deck but don't see the
-- rest of the main deck, until they open the main deck's own link (or it becomes public). One row per player and deck.
create table if not exists public.deck_entries (
  user_id    uuid not null references public.profiles(id) on delete cascade,
  deck_id    uuid not null references public.decks(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (user_id, deck_id)
);
create index if not exists deck_entries_deck on public.deck_entries (deck_id);
alter table public.deck_entries enable row level security;
drop policy if exists "Players see their deck entries" on public.deck_entries;
create policy "Players see their deck entries" on public.deck_entries for select to authenticated using (user_id = auth.uid());
grant select on public.deck_entries to authenticated;
revoke insert, update, delete on public.deck_entries from anon, authenticated;
revoke all on public.deck_entries from anon;

-- Is the rest of main deck rid hidden from this player? (they only have a deck inside it)
create or replace function public.deck_hidden_for(uid uuid, rid uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select uid is not null and exists (select 1 from public.decks r where r.id = rid and r.visibility <> 'public' and r.owner_id <> uid)
     and exists (select 1 from public.deck_entries en join public.decks e on e.id = en.deck_id
                 where en.user_id = uid and e.root_id = rid and e.id <> rid);
$$;

-- the deck and every subdeck under it
create or replace function public.deck_subtree(did uuid)
returns setof uuid language sql stable security definer set search_path = public as $$
  with recursive t as (
    select id, 0 as lvl from public.decks where id = did
    union all
    select d.id, t.lvl + 1 from public.decks d join t on d.parent_id = t.id where t.lvl < 10
  ) select id from t;
$$;
-- how many levels a deck's own tree has (1 = no subdecks)
create or replace function public.deck_height(did uuid)
returns int language sql stable security definer set search_path = public as $$
  with recursive t as (
    select id, 1 as n from public.decks where id = did
    union all
    select d.id, t.n + 1 from public.decks d join t on d.parent_id = t.id where t.n < 10
  ) select coalesce(max(n), 0) from t;
$$;
-- which level a deck is on (1 = a main deck)
create or replace function public.deck_level(did uuid)
returns int language sql stable security definer set search_path = public as $$
  with recursive up as (
    select id, parent_id, 1 as n from public.decks where id = did
    union all
    select d.id, d.parent_id, up.n + 1 from public.decks d join up on d.id = up.parent_id where up.n < 10
  ) select coalesce(max(n), 0) from up;
$$;
-- the other players who use a deck (or its subdecks): they study its cards, or keep it in a collection
create or replace function public.deck_audience(did uuid)
returns uuid[] language sql stable security definer set search_path = public as $$
  select coalesce(array_agg(distinct u), '{}') from (
    select sp.user_id as u from public.study_progress sp join public.deck_cards c on c.id = sp.note_id
      where c.deck_id in (select public.deck_subtree(did))
    union
    select co.owner_id from public.collection_decks cd join public.collections co on co.id = cd.collection_id
      where cd.deck_id in (select public.deck_subtree(did))
  ) x where u is distinct from auth.uid();
$$;
-- this player's own deck inside main deck rid that holds deck did (null if did is elsewhere in it)
create or replace function public.deck_entry_for(uid uuid, rid uuid, did uuid)
returns uuid language sql stable security definer set search_path = public as $$
  select e.id from public.deck_entries en join public.decks e on e.id = en.deck_id
  where en.user_id = uid and e.root_id = rid and e.id <> rid and did in (select public.deck_subtree(e.id))
  order by public.deck_level(e.id) limit 1;
$$;
-- after a move into a main deck that isn't public: those players keep their deck, but not the rest
create or replace function public.deck_keep_entries(aud uuid[], did uuid)
returns void language sql security definer set search_path = public as $$
  insert into public.deck_entries (user_id, deck_id) select u, did from unnest(aud) u
  where exists (select 1 from public.profiles where id = u) on conflict do nothing;
$$;
-- the note that goes with a move: public → "now part of", unlisted → "now unlisted", private → "no longer shared"
create or replace function public.deck_move_kind(rid uuid)
returns text language sql stable security definer set search_path = public as $$
  select case visibility when 'public' then 'moved' when 'unlisted' then 'unlisted' else 'unshared' end from public.decks where id = rid;
$$;

-- leave a note on those players' Messages pages
create or replace function public.deck_notify(aud uuid[], did uuid, mid uuid, k text)
returns int language plpgsql security definer set search_path = public as $$
declare n int;
begin
  if k is null or coalesce(array_length(aud, 1), 0) = 0 then return 0; end if;
  insert into public.deck_notices (user_id, deck_id, main_id, kind, deck_title, main_title, by_name, vis)
  select u, did, mid, k, left((select title from public.decks where id = did), 120),
         coalesce(left((select title from public.decks where id = mid), 130), ''),
         coalesce((select username from public.profiles where id = auth.uid()), ''),
         (select visibility from public.decks where id = did)
  from unnest(aud) u where exists (select 1 from public.profiles where id = u);
  get diagnostics n = row_count;
  return n;
end $$;

-- The decks picked for Combine, A to Z, with what will happen to each: your own are moved (or copied, if you
-- ticked "Make a new deck from copies"); other people's are always copied
create or replace function public.deck_combine_items(p_ids uuid[], p_copy boolean)
returns table (id uuid, title text, owner_name text, mine boolean, will text, cards int, ndecks int, height int,
               vis text, category text, front_lang text, back_lang text, studiers int, colls int)
language sql stable security definer set search_path = public as $$
  select d.id, d.title, p.username, d.owner_id = auth.uid(),
         case when d.owner_id = auth.uid() and not coalesce(p_copy, true) then 'move' else 'copy' end,
         (select count(*) from public.deck_cards c where c.root_id = d.id)::int,
         (select count(*) from public.decks s where s.root_id = d.id)::int,
         public.deck_height(d.id), d.visibility, d.category, d.front_lang, d.back_lang,
         (select count(distinct sp.user_id) from public.study_progress sp where sp.deck_id = d.id and sp.user_id <> auth.uid())::int,
         (select count(distinct co.owner_id) from public.collection_decks cd join public.collections co on co.id = cd.collection_id
           where cd.deck_id = d.id and co.owner_id <> auth.uid())::int
  from public.decks d join public.profiles p on p.id = d.owner_id
  where d.id = any(p_ids) and d.parent_id is null and public.deck_root_visible(d.id)
  order by lower(d.title), d.title, d.id;
$$;

-- What Combine would do, for its pop-up (nothing changes)
create or replace function public.deck_combine_preview(p_ids uuid[], p_copy boolean)
returns json language plpgsql stable security definer set search_path = public as $$
declare
  it record; items jsonb := '[]'::jsonb; parts jsonb := '[]'::jsonb; cur int := -1; cur_n int := 0;
begin
  if auth.uid() is null then raise exception 'Please log in first.'; end if;
  for it in select * from public.deck_combine_items(p_ids, p_copy) loop
    items := items || jsonb_build_array(to_jsonb(it));
    if it.cards > 10000 then
      parts := parts || jsonb_build_array(jsonb_build_array(it.id));
    else
      if cur < 0 or cur_n + it.cards > 10000 then
        parts := parts || jsonb_build_array('[]'::jsonb); cur := jsonb_array_length(parts) - 1; cur_n := 0;
      end if;
      parts := jsonb_set(parts, array[cur::text], (parts -> cur) || jsonb_build_array(it.id));
      cur_n := cur_n + it.cards;
    end if;
  end loop;
  return json_build_object('items', items, 'parts', parts,
    'my_cards', (select count(*) from public.deck_cards where owner_id = auth.uid()),
    'my_decks', (select count(*) from public.decks where owner_id = auth.uid()),
    'card_limit', public.content_limit(auth.uid(), 'cards'), 'deck_limit', public.content_limit(auth.uid(), 'decks'));
end $$;

-- Combine: make the new main deck (and "part 2" when it doesn't all fit and the player said yes),
-- then move or copy each deck into it, A to Z
create or replace function public.deck_combine(p_ids uuid[], p_title text, p_vis text, p_copy boolean,
                                               p_keep boolean, p_split boolean, p_site text)
returns json language plpgsql security definer set search_path = public as $$
declare
  me uuid := auth.uid();
  t text := btrim(coalesce(p_title, ''));
  it record; x record;
  n_items int := 0; total int := 0; add_cards int := 0; add_decks int := 0;
  part_of jsonb := '{}'::jsonb; parts_n int := 0; cur int := 0; cur_n int := 0;
  part_ids uuid[] := '{}'; pos int[] := '{}';
  cat text; fl text; bl text; first boolean := true;
  pid uuid; aud uuid[]; m jsonb; nid uuid; top uuid;
  moved int := 0; copied int := 0; told int := 0; k text;
begin
  if me is null then raise exception 'Please log in first.'; end if;
  if public.is_banned(me) then raise exception 'Your account is banned, so you can''t do that.'; end if;
  if not public.can_view() then raise exception 'This site is private.'; end if;
  if char_length(t) < 1 or char_length(t) > 110 then raise exception 'Give the main deck a name (up to 110 letters).'; end if;
  if p_vis is null or p_vis not in ('public', 'unlisted', 'private') then raise exception 'Choose who can see the main deck.'; end if;
  if coalesce(array_length(p_ids, 1), 0) < 1 or array_length(p_ids, 1) > 50 then raise exception 'Pick between 1 and 50 decks to combine.'; end if;

  -- check everything first, and share the decks out between the parts (A to Z; a part holds up to 10,000 cards)
  for it in select * from public.deck_combine_items(p_ids, p_copy) loop
    n_items := n_items + 1; total := total + it.cards;
    if it.will = 'copy' then add_cards := add_cards + it.cards; add_decks := add_decks + it.ndecks; end if;
    if it.height >= 5 then
      raise exception '"%" already has 5 levels of subdecks, so it can''t go inside another deck.', it.title;
    end if;
    if first then cat := it.category; fl := it.front_lang; bl := it.back_lang; first := false; end if;
    if cat is distinct from it.category then cat := 'Other'; end if;
    if fl is distinct from it.front_lang then fl := ''; end if;
    if bl is distinct from it.back_lang then bl := ''; end if;
    if it.cards > 10000 then
      parts_n := parts_n + 1; part_of := part_of || jsonb_build_object(it.id::text, parts_n);
    else
      if cur = 0 or cur_n + it.cards > 10000 then parts_n := parts_n + 1; cur := parts_n; cur_n := 0; end if;
      part_of := part_of || jsonb_build_object(it.id::text, cur); cur_n := cur_n + it.cards;
    end if;
  end loop;
  if n_items < (select count(distinct u) from unnest(p_ids) u) then raise exception 'One of those decks isn''t available any more.'; end if;
  if parts_n > 1 and not coalesce(p_split, false) then
    raise exception 'Together these decks have % cards. A main deck can hold up to 10,000.', to_char(total, 'FM999,999');
  end if;
  if public.content_limit(me, 'cards') is not null and (select count(*) from public.deck_cards where owner_id = me) + add_cards > public.content_limit(me, 'cards') then
    raise exception 'You''d have % cards. You can have up to % across all your decks. Choose fewer decks to copy.',
      to_char((select count(*) from public.deck_cards where owner_id = me) + add_cards, 'FM999,999,990'), to_char(public.content_limit(me, 'cards'), 'FM999,999,990');
  end if;
  if public.content_limit(me, 'decks') is not null and (select count(*) from public.decks where owner_id = me) + add_decks + parts_n > public.content_limit(me, 'decks') then
    raise exception 'You can have up to % decks (subdecks count too). Combining these would make %.',
      to_char(public.content_limit(me, 'decks'), 'FM999,999,990'), (select count(*) from public.decks where owner_id = me) + add_decks + parts_n;
  end if;

  perform set_config('pinquiz.deck_move', 'on', true);   -- (only for the rest of this action)
  for i in 1 .. parts_n loop
    insert into public.decks (owner_id, title, category, visibility, front_lang, back_lang)
    values (me, t || case when i > 1 then ' (part ' || i || ')' else '' end, coalesce(cat, 'Other'), p_vis, coalesce(fl, ''), coalesce(bl, ''))
    returning id into pid;
    part_ids := part_ids || pid; pos := pos || 0;
  end loop;

  for it in select * from public.deck_combine_items(p_ids, p_copy) loop
    cur := (part_of ->> it.id::text)::int; pid := part_ids[cur];
    if it.will = 'move' then
      aud := public.deck_audience(it.id);
      update public.decks set moved_from_vis = visibility where id = it.id;
      update public.decks set parent_id = pid, root_id = pid, position = pos[cur] where id = it.id;
      update public.decks set root_id = pid where root_id = it.id and id <> it.id;
      update public.deck_cards set root_id = pid where root_id = it.id;
      update public.study_progress set deck_id = pid where deck_id = it.id;
      update public.study_log set deck_id = pid where deck_id = it.id;
      if it.vis <> 'private' then
        k := public.deck_move_kind(pid);
        told := told + public.deck_notify(aud, it.id, case when k = 'moved' then pid end, k);
        if k <> 'moved' then perform public.deck_keep_entries(aud, it.id); end if;
      end if;
      moved := moved + 1;
    else
      -- copy the deck (and its subdecks) inside the new main deck; pictures are shared, not copied
      m := '{}'::jsonb; top := null;
      for x in
        with recursive tr as (
          select d.*, 0 as lvl from public.decks d where d.id = it.id
          union all
          select d.*, tr.lvl + 1 from public.decks d join tr on d.parent_id = tr.id where tr.lvl < 10
        ) select * from tr order by lvl, position, created_at
      loop
        insert into public.decks (owner_id, parent_id, title, description, category, visibility, front_lang, back_lang, position,
                                  credit_name, credit_url, source_url, source_site, credit_locked)
        values (me, case when x.parent_id is null then pid else (m ->> x.parent_id::text)::uuid end,
                x.title, x.description, x.category, p_vis, x.front_lang, x.back_lang,
                case when x.parent_id is null then pos[cur] else x.position end,
                case when x.parent_id is not null then null when it.mine or x.credit_locked or x.credit_name is not null then x.credit_name else it.owner_name end,
                case when x.parent_id is not null then null when it.mine or x.credit_locked or x.credit_name is not null then x.credit_url
                     else left(coalesce(p_site, '') || '#/deck/' || x.id::text, 500) end,
                case when x.parent_id is not null then null when it.mine or x.credit_locked or x.credit_name is not null then x.source_url
                     else left(coalesce(p_site, '') || '#/deck/' || x.id::text, 500) end,
                case when x.parent_id is not null then null when it.mine or x.credit_locked or x.credit_name is not null then x.source_site else 'this site' end,
                x.parent_id is null and (x.credit_locked or not it.mine))
        returning id into nid;
        m := m || jsonb_build_object(x.id::text, nid);
        -- the cards, and (if the player wants) their own study progress on them
        with src as (
          select c.*, gen_random_uuid() as new_id from public.deck_cards c where c.deck_id = x.id
        ), ins as (
          insert into public.deck_cards (id, deck_id, owner_id, kind, front, back, hint, tags, image_url, image_path, img_w, img_h,
                                         back_image_url, back_image_path, back_img_w, back_img_h, occl)
          select s.new_id, nid, me, s.kind, s.front, s.back, s.hint, s.tags, s.image_url, s.image_path, s.img_w, s.img_h,
                 s.back_image_url, s.back_image_path, s.back_img_w, s.back_img_h, s.occl
          from src s order by s.position, s.created_at
          returning id
        )
        insert into public.study_progress (user_id, card_key, note_id, deck_id, state, due, stability, difficulty, step, reps, lapses,
                                           last_review, suspended, buried_day, flag, leech, updated_at)
        select me, 'n:' || s.new_id::text || substr(sp.card_key, char_length('n:' || s.id::text) + 1), s.new_id, pid,
               sp.state, sp.due, sp.stability, sp.difficulty, sp.step, sp.reps, sp.lapses, sp.last_review, sp.suspended,
               sp.buried_day, sp.flag, sp.leech, now()
        from src s join public.study_progress sp on sp.note_id = s.id and sp.user_id = me
        where coalesce(p_keep, true) and (select count(*) from ins) >= 0;
      end loop;
      copied := copied + 1;
    end if;
    pos[cur] := pos[cur] + 1;
  end loop;
  return json_build_object('parts', (select json_agg(json_build_object('id', d.id, 'title', d.title) order by d.created_at, d.title)
                                     from public.decks d where d.id = any(part_ids)),
                           'moved', moved, 'copied', copied, 'told', told);
end $$;

-- What "Move into another deck" can do for one deck: the decks it could go into, and who would be told
create or replace function public.deck_move_preview(did uuid)
returns json language plpgsql stable security definer set search_path = public as $$
declare d public.decks; h int; n int;
begin
  select * into d from public.decks where id = did and owner_id = auth.uid();
  if not found then return null; end if;
  h := public.deck_height(did);
  n := (select count(*) from public.deck_cards where deck_id in (select public.deck_subtree(did)));
  return json_build_object(
    'id', d.id, 'title', d.title, 'is_main', d.parent_id is null, 'cards', n, 'height', h,
    'root_id', d.root_id, 'root_vis', (select visibility from public.decks where id = d.root_id),
    'was_vis', coalesce(d.moved_from_vis, (select visibility from public.decks where id = d.root_id)),
    'studiers', (select count(distinct sp.user_id) from public.study_progress sp join public.deck_cards c on c.id = sp.note_id
                 where c.deck_id in (select public.deck_subtree(did)) and sp.user_id <> auth.uid()),
    'colls', (select count(distinct co.owner_id) from public.collection_decks cd join public.collections co on co.id = cd.collection_id
              where cd.deck_id in (select public.deck_subtree(did)) and co.owner_id <> auth.uid()),
    'targets', coalesce((select json_agg(x order by lower(x.root_title), x.root_id, x.lvl, lower(x.title)) from (
        select t.id, t.title, t.root_id, r.title as root_title, r.visibility as root_vis, public.deck_level(t.id) as lvl,
               (select count(*) from public.deck_cards c where c.root_id = t.root_id)::int as root_cards,
               t.id = d.parent_id as here
        from public.decks t join public.decks r on r.id = t.root_id
        where t.owner_id = auth.uid() and t.id not in (select public.deck_subtree(did))) x), '[]'::json));
end $$;

-- Move one of your decks (with its subdecks) inside another of your decks
create or replace function public.deck_move(did uuid, target uuid)
returns json language plpgsql security definer set search_path = public as $$
declare
  me uuid := auth.uid(); d public.decks; tg public.decks; nr uuid; n int; lv int; h int; aud uuid[]; told int := 0; old_vis text; new_vis text;
begin
  if me is null then raise exception 'Please log in first.'; end if;
  if public.is_banned(me) then raise exception 'Your account is banned, so you can''t do that.'; end if;
  if not public.can_view() then raise exception 'This site is private.'; end if;
  select * into d from public.decks where id = did and owner_id = me;
  if not found then raise exception 'You can only move your own decks.'; end if;
  select * into tg from public.decks where id = target and owner_id = me;
  if not found then raise exception 'You can only move a deck into one of your own decks.'; end if;
  if target in (select public.deck_subtree(did)) then raise exception 'A deck can''t go inside itself or one of its own subdecks.'; end if;
  if d.parent_id = target then raise exception '"%" is already in "%".', d.title, tg.title; end if;
  lv := public.deck_level(target); h := public.deck_height(did);
  if lv + h > 5 then raise exception 'That would make more than 5 levels of subdecks. Pick a deck higher up.'; end if;
  nr := tg.root_id;
  if nr <> d.root_id then
    n := (select count(*) from public.deck_cards where deck_id in (select public.deck_subtree(did)));
    if (select count(*) from public.deck_cards where root_id = nr) + n > 10000 then
      raise exception '"%" doesn''t fit in "%": together they''d have % cards, and a main deck can hold up to 10,000. You can move it into another deck, or keep it as its own deck.',
        d.title, (select title from public.decks where id = nr), to_char((select count(*) from public.deck_cards where root_id = nr) + n, 'FM999,999');
    end if;
    aud := public.deck_audience(did);
  end if;
  old_vis := (select visibility from public.decks where id = d.root_id);
  new_vis := (select visibility from public.decks where id = nr);
  perform set_config('pinquiz.deck_move', 'on', true);
  if d.parent_id is null then update public.decks set moved_from_vis = visibility where id = did; end if;
  update public.decks set parent_id = target, root_id = nr,
         position = coalesce((select max(position) + 1 from public.decks where parent_id = target), 0) where id = did;
  update public.decks set root_id = nr where id in (select public.deck_subtree(did)) and id <> did;
  update public.deck_cards set root_id = nr where deck_id in (select public.deck_subtree(did));
  if nr <> d.root_id then
    update public.study_progress set deck_id = nr where note_id in (select c.id from public.deck_cards c where c.deck_id in (select public.deck_subtree(did)));
    update public.study_log set deck_id = nr where note_id in (select c.id from public.deck_cards c where c.deck_id in (select public.deck_subtree(did)));
    if old_vis <> 'private' then
      told := public.deck_notify(aud, did, case when new_vis = 'public' then nr end, public.deck_move_kind(nr));
      if new_vis <> 'public' then perform public.deck_keep_entries(aud, did); end if;
    end if;
  end if;
  return json_build_object('root_id', nr, 'told', told);
end $$;

-- Take a subdeck back out: it becomes its own main deck again (with its subdecks)
create or replace function public.deck_make_own(did uuid, p_vis text)
returns json language plpgsql security definer set search_path = public as $$
declare me uuid := auth.uid(); d public.decks; aud uuid[]; old_vis text; told int := 0;
begin
  if me is null then raise exception 'Please log in first.'; end if;
  if public.is_banned(me) then raise exception 'Your account is banned, so you can''t do that.'; end if;
  if not public.can_view() then raise exception 'This site is private.'; end if;
  if p_vis is null or p_vis not in ('public', 'unlisted', 'private') then raise exception 'Choose who can see the deck.'; end if;
  select * into d from public.decks where id = did and owner_id = me;
  if not found then raise exception 'You can only change your own decks.'; end if;
  if d.parent_id is null then raise exception '"%" is already its own deck.', d.title; end if;
  old_vis := (select visibility from public.decks where id = d.root_id);
  aud := public.deck_audience(did);
  perform set_config('pinquiz.deck_move', 'on', true);
  update public.decks set parent_id = null, root_id = did, visibility = p_vis, moved_from_vis = null, position = 0 where id = did;
  update public.decks set root_id = did where id in (select public.deck_subtree(did)) and id <> did;
  update public.deck_cards set root_id = did where deck_id in (select public.deck_subtree(did));
  update public.study_progress set deck_id = did where note_id in (select c.id from public.deck_cards c where c.deck_id in (select public.deck_subtree(did)));
  update public.study_log set deck_id = did where note_id in (select c.id from public.deck_cards c where c.deck_id in (select public.deck_subtree(did)));
  delete from public.deck_entries where deck_id in (select public.deck_subtree(did));
  if p_vis <> 'private' then told := public.deck_notify(aud, did, did, 'own');
  elsif old_vis <> 'private' then told := public.deck_notify(aud, did, null, 'unshared');
  end if;
  return json_build_object('root_id', did, 'told', told);
end $$;

-- Move a subdeck up or down among its neighbours (dir -1 = up, 1 = down)
create or replace function public.deck_reorder(did uuid, dir int)
returns void language plpgsql security definer set search_path = public as $$
declare d public.decks; o record;
begin
  select * into d from public.decks where id = did and owner_id = auth.uid();
  if not found then raise exception 'You can only change your own decks.'; end if;
  if d.parent_id is null then return; end if;
  -- number the neighbours 0, 1, 2… in their current order first
  update public.decks s set position = r.rn from (
    select id, (row_number() over (order by position, created_at, id) - 1)::int as rn from public.decks where parent_id = d.parent_id
  ) r where s.id = r.id and s.position is distinct from r.rn;
  select * into d from public.decks where id = did;
  select id, position into o from public.decks where parent_id = d.parent_id
    and case when dir < 0 then position < d.position else position > d.position end
    order by case when dir < 0 then -position else position end limit 1;
  if o.id is null then return; end if;
  update public.decks set position = o.position where id = did;
  update public.decks set position = d.position where id = o.id;
end $$;

-- A deck kept in a collection may now be part of another deck: show it with its main deck's name
create or replace function public.collection_deck_list(cid uuid)
returns json language sql stable security definer set search_path = public as $$
  select coalesce(json_agg(x order by x.position), '[]'::json) from (
    select d.id, d.title, d.category, d.visibility, d.owner_id, p.username as owner_name, cd.position, d.created_at, d.credit_name,
           case when d.parent_id is null or public.deck_hidden_for(auth.uid(), d.root_id) then null else d.root_id end as part_of_id,
           case when d.parent_id is null or public.deck_hidden_for(auth.uid(), d.root_id) then null else (select r.title from public.decks r where r.id = d.root_id) end as part_of_title,
           (select coalesce(sum(n.n_cards), 0) from public.deck_cards n where n.deck_id in (select public.deck_subtree(d.id)))::int as card_count,
           (select count(*) from public.deck_cards n where n.deck_id in (select public.deck_subtree(d.id)))::int as note_count,
           (select count(*) from public.decks s where s.id in (select public.deck_subtree(d.id)) and s.id <> d.id)::int as subdeck_count,
           (select count(distinct sp.user_id) from public.study_progress sp where sp.deck_id = d.root_id)::int as studiers,
           (select n.image_url from public.deck_cards n where n.deck_id in (select public.deck_subtree(d.id)) and n.image_url is not null order by n.position limit 1) as cover
    from public.collection_decks cd
    join public.collections c on c.id = cd.collection_id
    join public.decks d on d.id = cd.deck_id
    join public.profiles p on p.id = d.owner_id
    where cd.collection_id = cid
      and ((c.is_public and not public.is_banned(c.owner_id) and public.can_view()) or c.owner_id = auth.uid() or public.is_moderator())
      and (d.visibility = 'public' or d.owner_id = auth.uid() or (d.visibility = 'unlisted' and (c.owner_id = auth.uid() or public.is_moderator())))
      and (not public.is_banned(d.owner_id) or d.owner_id = auth.uid() or public.is_moderator())
  ) x;
$$;

-- When a creator changes who can see a main deck, the players who use it get a note. Going public shows them
-- the whole main deck from then on.
create or replace function public.decks_vis_notify()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if coalesce(current_setting('pinquiz.deck_move', true), '') = 'on' then return null; end if;   -- (Combine and Move send their own)
  if new.parent_id is null and old.parent_id is null and new.visibility is distinct from old.visibility then
    if new.visibility = 'public' then
      delete from public.deck_entries en using public.decks e where e.id = en.deck_id and e.root_id = new.id;
    end if;
    perform public.deck_notify(public.deck_audience(new.id), new.id, null,
      case new.visibility when 'public' then 'public' when 'unlisted' then 'unlisted' else 'unshared' end);
  end if;
  return null;
end $$;
drop trigger if exists decks_vis_notify on public.decks;
create trigger decks_vis_notify after update of visibility on public.decks
  for each row execute function public.decks_vis_notify();

revoke all on function public.deck_subtree(uuid)                    from public, anon, authenticated;
revoke all on function public.deck_height(uuid)                     from public, anon, authenticated;
revoke all on function public.deck_level(uuid)                      from public, anon, authenticated;
revoke all on function public.deck_audience(uuid)                   from public, anon, authenticated;
revoke all on function public.deck_notify(uuid[], uuid, uuid, text) from public, anon, authenticated;
revoke all on function public.deck_hidden_for(uuid, uuid)           from public, anon, authenticated;
revoke all on function public.deck_entry_for(uuid, uuid, uuid)      from public, anon, authenticated;
revoke all on function public.deck_keep_entries(uuid[], uuid)       from public, anon, authenticated;
revoke all on function public.deck_move_kind(uuid)                  from public, anon, authenticated;
revoke all on function public.decks_vis_notify()                    from public, anon, authenticated;
revoke all on function public.deck_combine_items(uuid[], boolean)   from public, anon, authenticated;
revoke all on function public.deck_combine_preview(uuid[], boolean) from public, anon;
revoke all on function public.deck_combine(uuid[], text, text, boolean, boolean, boolean, text) from public, anon;
revoke all on function public.deck_move_preview(uuid)               from public, anon;
revoke all on function public.deck_move(uuid, uuid)                 from public, anon;
revoke all on function public.deck_make_own(uuid, text)             from public, anon;
revoke all on function public.deck_reorder(uuid, int)               from public, anon;
grant execute on function public.deck_combine_preview(uuid[], boolean) to authenticated;
grant execute on function public.deck_combine(uuid[], text, text, boolean, boolean, boolean, text) to authenticated;
grant execute on function public.deck_move_preview(uuid)            to authenticated;
grant execute on function public.deck_move(uuid, uuid)              to authenticated;
grant execute on function public.deck_make_own(uuid, text)          to authenticated;
grant execute on function public.deck_reorder(uuid, int)            to authenticated;
grant execute on function public.collection_deck_list(uuid)         to anon, authenticated;

-- ---------- 7k. Due dates (version 26) ----------
-- A deck's owner can suggest a date when its questions should be learned by ("due date"). Each player can keep it,
-- pick their own date, or turn it off: that part is kept in the player's own study settings. A new, empty column:
-- nothing already saved is changed.
alter table public.decks add column if not exists due_date date;
do $$ begin
  if not exists (select 1 from pg_constraint where conname = 'decks_due_date_sane') then
    alter table public.decks add constraint decks_due_date_sane check (due_date is null or (due_date > date '2000-01-01' and due_date < date '2200-01-01'));
  end if;
end $$;

-- "Make many cards at once" in parts: which parts of a big upload are in the deck, like {"of": 3, "got": [1, 3]},
-- so the note after each part is right on any device. A new, empty column.
alter table public.decks add column if not exists parts_in jsonb;
do $$ begin
  if not exists (select 1 from pg_constraint where conname = 'decks_parts_in_small') then
    alter table public.decks add constraint decks_parts_in_small check (parts_in is null or pg_column_size(parts_in) < 4000);
  end if;
end $$;

-- When a deck's owner sets or changes its suggested due date, the players who study it get a note on their Messages
-- page (an older note about it that they haven't read yet is replaced, so there's only one). Not for private decks.
create or replace function public.decks_due_notify()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if new.parent_id is null and new.due_date is not null and new.due_date is distinct from old.due_date and new.visibility <> 'private' then
    delete from public.deck_notices n where n.kind = 'due' and n.deck_id in (select id from public.decks where root_id = new.id)
      and not exists (select 1 from public.message_states s where s.user_id = n.user_id and s.msg_key = 'n:' || n.id::text and s.read_at is not null);
    -- a player who only has their own deck inside this main deck (hidden from them) hears about their deck, by its name
    insert into public.deck_notices (user_id, deck_id, kind, deck_title, by_name, vis, due, due_was)
    select x.u, coalesce(en.id, new.id), 'due', left(coalesce(en.title, new.title), 120), coalesce((select username from public.profiles where id = new.owner_id), ''),
           new.visibility, new.due_date, old.due_date
    from (select distinct sp.user_id as u from public.study_progress sp where sp.deck_id = new.id and sp.user_id <> new.owner_id) x
    left join lateral (select e.id, e.title from public.deck_entries de join public.decks e on e.id = de.deck_id
        where de.user_id = x.u and e.root_id = new.id and e.id <> new.id and public.deck_hidden_for(x.u, new.id)
        order by public.deck_level(e.id) limit 1) en on true
    where exists (select 1 from public.profiles where id = x.u);
  end if;
  return null;
end $$;
drop trigger if exists decks_due_notify on public.decks;
create trigger decks_due_notify after update of due_date on public.decks
  for each row execute function public.decks_due_notify();
revoke all on function public.decks_due_notify() from public, anon, authenticated;

-- Done! You should see "Success. No rows returned".

-- =====================================================================
--  Make yourself a moderator (do this once, AFTER you've made an account on your site)
--  Copy the 3 lines below into a NEW query, remove the "-- " at the start of each line,
--  put your account's email between the quote marks, and click Run.
-- =====================================================================
-- insert into public.moderators (user_id)
-- select id from auth.users where lower(email) = lower('your-email@example.com')
-- on conflict do nothing;
