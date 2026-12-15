-- ============================================================
-- Carniere: database condiviso delle catture
-- Da incollare una volta sola in Supabase → SQL Editor → Run.
-- Poi in Authentication → Sign In / Providers attiva "Allow anonymous sign-ins":
-- l'app fa entrare con il solo soprannome, senza email e password.
-- Il file si può rieseguire tutto anche dopo: non cancella niente.
-- ============================================================

-- Profili: il nome con cui ti vedono gli altri
create table if not exists public.profiles (
  id uuid primary key references auth.users on delete cascade,
  nickname text not null check (char_length(nickname) between 2 and 30),
  created_at timestamptz not null default now()
);
alter table public.profiles enable row level security;
drop policy if exists "profili leggibili dagli iscritti" on public.profiles;
create policy "profili leggibili dagli iscritti" on public.profiles
  for select to authenticated using (true);
drop policy if exists "modifica il tuo profilo" on public.profiles;
create policy "modifica il tuo profilo" on public.profiles
  for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

-- Alla registrazione crea il profilo col nome scelto
create or replace function public.crea_profilo()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, nickname)
  values (new.id, coalesce(nullif(trim(new.raw_user_meta_data->>'nickname'), ''), 'Pescatore'))
  on conflict (id) do nothing;
  return new;
end $$;
drop trigger if exists crea_profilo on auth.users;
create trigger crea_profilo after insert on auth.users
  for each row execute function public.crea_profilo();

-- Catture complete: le vede SOLO chi le ha registrate (fa anche da backup)
create table if not exists public.catches (
  id text primary key check (char_length(id) between 6 and 64),
  user_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  visibility text not null default 'privata' check (visibility in ('esatta','zona','privata')),
  t timestamptz not null,
  lat double precision not null check (lat between -90 and 90),
  lon double precision not null check (lon between -180 and 180),
  data jsonb not null default '{}'::jsonb,
  photo_path text,
  updated_at timestamptz not null default now()
);
create index if not exists catches_user_idx on public.catches (user_id);
alter table public.catches enable row level security;
drop policy if exists "leggi le tue catture" on public.catches;
create policy "leggi le tue catture" on public.catches
  for select to authenticated using (user_id = auth.uid());
drop policy if exists "aggiungi le tue catture" on public.catches;
create policy "aggiungi le tue catture" on public.catches
  for insert to authenticated with check (user_id = auth.uid());
drop policy if exists "modifica le tue catture" on public.catches;
create policy "modifica le tue catture" on public.catches
  for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
drop policy if exists "cancella le tue catture" on public.catches;
create policy "cancella le tue catture" on public.catches
  for delete to authenticated using (user_id = auth.uid());

-- Catture condivise: copia pubblica per gli iscritti, compilata solo dal database.
-- "zona": posizione arrotondata a circa 1 km, senza nome dello spot e note.
-- "privata": non compare qui.
create table if not exists public.shared_catches (
  id text primary key references public.catches(id) on delete cascade,
  user_id uuid not null references public.profiles(id) on delete cascade,
  precise boolean not null,
  t timestamptz not null,
  lat double precision not null,
  lon double precision not null,
  data jsonb not null,
  photo_path text,
  updated_at timestamptz not null default now()
);
create index if not exists shared_t_idx on public.shared_catches (t desc);
alter table public.shared_catches enable row level security;
drop policy if exists "catture condivise leggibili dagli iscritti" on public.shared_catches;
create policy "catture condivise leggibili dagli iscritti" on public.shared_catches
  for select to authenticated using (true);
-- nessuna policy di scrittura: solo il trigger qui sotto può scriverci

create or replace function public.aggiorna_condivisa()
returns trigger language plpgsql security definer set search_path = public as $$
declare d jsonb;
begin
  if new.visibility = 'privata' then
    delete from public.shared_catches where id = new.id;
    return new;
  end if;
  -- mai la posizione esatta dentro i dati del meteo
  d := new.data #- '{cond,lat}' #- '{cond,lon}';
  if new.visibility = 'zona' then
    d := d - 'spot' - 'notes' - 'place';
  end if;
  insert into public.shared_catches (id, user_id, precise, t, lat, lon, data, photo_path, updated_at)
  values (
    new.id, new.user_id, new.visibility = 'esatta', new.t,
    case when new.visibility = 'esatta' then new.lat else round(new.lat::numeric, 2)::double precision end,
    case when new.visibility = 'esatta' then new.lon else round(new.lon::numeric, 2)::double precision end,
    d, new.photo_path, now())
  on conflict (id) do update set
    precise = excluded.precise, t = excluded.t, lat = excluded.lat, lon = excluded.lon,
    data = excluded.data, photo_path = excluded.photo_path, updated_at = now();
  return new;
end $$;
drop trigger if exists aggiorna_condivisa on public.catches;
create trigger aggiorna_condivisa after insert or update on public.catches
  for each row execute function public.aggiorna_condivisa();

-- Foto: cartella pubblica in lettura, ognuno scrive solo nella propria
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('foto', 'foto', true, 2097152, array['image/jpeg'])
on conflict (id) do update set public = true, file_size_limit = 2097152, allowed_mime_types = array['image/jpeg'];
drop policy if exists "carica le tue foto" on storage.objects;
create policy "carica le tue foto" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'foto' and (storage.foldername(name))[1] = auth.uid()::text);
drop policy if exists "sostituisci le tue foto" on storage.objects;
create policy "sostituisci le tue foto" on storage.objects
  for update to authenticated
  using (bucket_id = 'foto' and (storage.foldername(name))[1] = auth.uid()::text);
drop policy if exists "cancella le tue foto" on storage.objects;
create policy "cancella le tue foto" on storage.objects
  for delete to authenticated
  using (bucket_id = 'foto' and (storage.foldername(name))[1] = auth.uid()::text);
drop policy if exists "leggi le tue foto" on storage.objects;
create policy "leggi le tue foto" on storage.objects
  for select to authenticated
  using (bucket_id = 'foto' and (storage.foldername(name))[1] = auth.uid()::text);

-- ============================================================
-- Soprannome + PIN: per rientrare con lo stesso nome da qualsiasi telefono
-- ============================================================
create extension if not exists pgcrypto with schema extensions;
alter table public.profiles add column if not exists pin_hash text;
alter table public.profiles add column if not exists pin_errori int not null default 0;
alter table public.profiles add column if not exists bloccato_fino timestamptz;

-- Gli altri vedono solo nome e data, mai il PIN (neanche cifrato)
revoke select, update on public.profiles from anon, authenticated;
grant select (id, nickname, created_at) on public.profiles to authenticated;
grant update (nickname) on public.profiles to authenticated;

-- Profili con lo stesso nome (maiuscole e spazi non contano), escluso chi chiede
create or replace function public._stesso_nome(nick text, escludi uuid)
returns table (id uuid, pin_hash text, bloccato_fino timestamptz, anonimo boolean)
language sql stable security definer set search_path = public as $$
  select p.id, p.pin_hash, p.bloccato_fino, coalesce(u.is_anonymous, false)
  from public.profiles p left join auth.users u on u.id = p.id
  where lower(trim(p.nickname)) = lower(trim(nick)) and p.id is distinct from escludi
$$;
revoke all on function public._stesso_nome(text, uuid) from public, anon, authenticated;

-- Controllo prima di entrare: nuovo | ok | senza_pin | pin_sbagliato | bloccato | email | non_valido
-- 5 PIN sbagliati di fila bloccano quel nome per 15 minuti.
create or replace function public._controlla(nick text, pin text, escludi uuid)
returns text language plpgsql volatile security definer set search_path = public, extensions as $$
declare r record;
begin
  if char_length(trim(coalesce(nick, ''))) not between 2 and 30 or coalesce(pin, '') !~ '^[0-9]{4,8}$' then
    return 'non_valido';
  end if;
  for r in select * from public._stesso_nome(nick, escludi) where pin_hash is not null loop
    if r.bloccato_fino > now() then return 'bloccato'; end if;
    if r.pin_hash = crypt(pin, r.pin_hash) then
      update public.profiles set pin_errori = 0, bloccato_fino = null where id = r.id;
      return 'ok';
    end if;
    update public.profiles set
      bloccato_fino = case when pin_errori + 1 >= 5 then now() + interval '15 minutes' end,
      pin_errori = case when pin_errori + 1 >= 5 then 0 else pin_errori + 1 end
    where id = r.id;
    return 'pin_sbagliato';
  end loop;
  if exists (select 1 from public._stesso_nome(nick, escludi) where not anonimo) then return 'email'; end if;
  if exists (select 1 from public._stesso_nome(nick, escludi)) then return 'senza_pin'; end if;
  return 'nuovo';
end $$;
revoke all on function public._controlla(text, text, uuid) from public, anon, authenticated;

create or replace function public.verifica_soprannome(nick text, pin text)
returns text language sql volatile security definer set search_path = public as $$
  select public._controlla(nick, pin, auth.uid())
$$;
revoke all on function public.verifica_soprannome(text, text) from public;
grant execute on function public.verifica_soprannome(text, text) to anon, authenticated;

-- Prende il soprannome per l'utente collegato. Se il nome esisteva già (stesso PIN, oppure
-- vecchio profilo senza PIN) le sue catture passano a questo accesso e il vecchio profilo sparisce:
-- così tutte le uscite finiscono sotto un unico nome. Gli account con email non vengono toccati.
create or replace function public.prendi_soprannome(nick text, pin text)
returns text language plpgsql volatile security definer set search_path = public, extensions as $$
declare io uuid := auth.uid(); esito text; vecchi uuid[];
begin
  if io is null then return 'non_valido'; end if;
  if not exists (select 1 from public.profiles where id = io) then return 'non_valido'; end if;
  esito := public._controlla(nick, pin, io);
  if esito not in ('nuovo', 'ok', 'senza_pin') then return esito; end if;
  select coalesce(array_agg(id), '{}') into vecchi from public._stesso_nome(nick, io)
  where anonimo and (pin_hash is null or pin_hash = crypt(pin, pin_hash));
  update public.catches set user_id = io where user_id = any(vecchi);
  update public.shared_catches set user_id = io where user_id = any(vecchi);
  delete from public.profiles where id = any(vecchi);
  update public.profiles set nickname = trim(nick), pin_hash = crypt(pin, gen_salt('bf')),
    pin_errori = 0, bloccato_fino = null where id = io;
  return esito;
end $$;
revoke all on function public.prendi_soprannome(text, text) from public, anon;
grant execute on function public.prendi_soprannome(text, text) to authenticated;

create or replace function public.ho_il_pin()
returns boolean language sql stable security definer set search_path = public as $$
  select coalesce((select pin_hash is not null from public.profiles where id = auth.uid()), false)
$$;
revoke all on function public.ho_il_pin() from public, anon;
grant execute on function public.ho_il_pin() to authenticated;

-- Chi ha condiviso catture: visibile anche prima di entrare, per ricordarsi il proprio nome
create or replace function public.soprannomi_community()
returns table (nickname text, catture bigint, ultima timestamptz, con_pin boolean)
language sql stable security definer set search_path = public as $$
  select min(p.nickname), count(s.id), max(s.t), bool_or(p.pin_hash is not null)
  from public.profiles p join public.shared_catches s on s.user_id = p.id
  group by lower(trim(p.nickname))
  order by max(s.t) desc
  limit 300
$$;
revoke all on function public.soprannomi_community() from public;
grant execute on function public.soprannomi_community() to anon, authenticated;
