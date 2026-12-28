-- ============================================================
-- Carniere: database condiviso delle catture
-- Da incollare una volta sola in Supabase → SQL Editor → Run.
-- Poi in Authentication → Sign In / Providers attiva "Allow anonymous sign-ins":
-- l'app fa entrare con un nome e un PIN scelto al primo accesso, senza email.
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
-- PIN cifrato e blocco dopo troppi errori: dall'app non si leggono mai
alter table public.profiles add column if not exists pin_hash text;
alter table public.profiles add column if not exists pin_errori int not null default 0;
alter table public.profiles add column if not exists bloccato_fino timestamptz;
-- nome e PIN si cambiano solo con salva_profilo(), così non ce ne sono due uguali
drop policy if exists "modifica il tuo profilo" on public.profiles;
revoke select, update on public.profiles from anon, authenticated;
grant select (id, nickname, created_at) on public.profiles to authenticated;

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

-- Accessi: ogni telefono ha il suo accesso anonimo, qui c'è scritto a quale profilo porta.
-- Così lo stesso nome si usa da più telefoni insieme e le catture stanno in un posto solo.
create table if not exists public.accessi (
  user_id uuid primary key references auth.users on delete cascade,
  profilo uuid not null references public.profiles(id) on delete cascade
);
create index if not exists accessi_profilo_idx on public.accessi (profilo);
alter table public.accessi enable row level security;
revoke all on public.accessi from anon, authenticated;
-- nessuna policy: la leggono e la scrivono solo le funzioni qui sotto

create or replace function public.mio_profilo()
returns uuid language sql stable security definer set search_path = public as $$
  select coalesce((select profilo from public.accessi where user_id = auth.uid()), auth.uid())
$$;
revoke all on function public.mio_profilo() from public, anon;
grant execute on function public.mio_profilo() to authenticated;

-- La cartella delle foto è mia? Vale anche per quelle degli accessi uniti al mio profilo.
create or replace function public.mia_cartella(cartella text)
returns boolean language sql stable security definer set search_path = public as $$
  select coalesce(cartella = public.mio_profilo()::text or exists (
    select 1 from public.accessi where profilo = public.mio_profilo() and user_id::text = cartella), false)
$$;
revoke all on function public.mia_cartella(text) from public, anon;
grant execute on function public.mia_cartella(text) to authenticated;

-- Catture complete: le vede SOLO chi le ha registrate (fa anche da backup)
create table if not exists public.catches (
  id text primary key check (char_length(id) between 6 and 64),
  user_id uuid not null default public.mio_profilo() references public.profiles(id) on delete cascade,
  visibility text not null default 'privata' check (visibility in ('esatta','zona','privata')),
  t timestamptz not null,
  lat double precision not null check (lat between -90 and 90),
  lon double precision not null check (lon between -180 and 180),
  data jsonb not null default '{}'::jsonb,
  photo_path text,
  updated_at timestamptz not null default now()
);
alter table public.catches alter column user_id set default public.mio_profilo();
create index if not exists catches_user_idx on public.catches (user_id);
alter table public.catches enable row level security;
drop policy if exists "leggi le tue catture" on public.catches;
create policy "leggi le tue catture" on public.catches
  for select to authenticated using (user_id = (select public.mio_profilo()));
drop policy if exists "aggiungi le tue catture" on public.catches;
create policy "aggiungi le tue catture" on public.catches
  for insert to authenticated with check (user_id = (select public.mio_profilo()));
drop policy if exists "modifica le tue catture" on public.catches;
create policy "modifica le tue catture" on public.catches
  for update to authenticated using (user_id = (select public.mio_profilo())) with check (user_id = (select public.mio_profilo()));
drop policy if exists "cancella le tue catture" on public.catches;
create policy "cancella le tue catture" on public.catches
  for delete to authenticated using (user_id = (select public.mio_profilo()));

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
  with check (bucket_id = 'foto' and public.mia_cartella((storage.foldername(name))[1]));
drop policy if exists "sostituisci le tue foto" on storage.objects;
create policy "sostituisci le tue foto" on storage.objects
  for update to authenticated
  using (bucket_id = 'foto' and public.mia_cartella((storage.foldername(name))[1]));
drop policy if exists "cancella le tue foto" on storage.objects;
create policy "cancella le tue foto" on storage.objects
  for delete to authenticated
  using (bucket_id = 'foto' and public.mia_cartella((storage.foldername(name))[1]));
drop policy if exists "leggi le tue foto" on storage.objects;
create policy "leggi le tue foto" on storage.objects
  for select to authenticated
  using (bucket_id = 'foto' and public.mia_cartella((storage.foldername(name))[1]));

-- ============================================================
-- Accesso con nome e PIN
-- ============================================================
create extension if not exists pgcrypto with schema extensions;
-- Funzioni delle versioni precedenti
drop function if exists public.verifica_soprannome(text, text);
drop function if exists public.prendi_soprannome(text, text);
drop function if exists public.ho_il_pin();
drop function if exists public._controlla(text, text, uuid);
drop function if exists public._stesso_nome(text, uuid);
drop function if exists public.entra_con_nome(text);
drop function if exists public.cambia_nome(text);
drop function if exists public.mio_accesso();

-- Il profilo di chi è collegato (nessuna riga se non è collegato)
create function public.mio_accesso()
returns table (id uuid, nickname text, con_pin boolean)
language sql stable security definer set search_path = public as $$
  select p.id, p.nickname, p.pin_hash is not null from public.profiles p where p.id = public.mio_profilo()
$$;
revoke all on function public.mio_accesso() from public;
grant execute on function public.mio_accesso() to anon, authenticated;

-- Nome e PIN vanno bene insieme? nuovo | ok | senza_pin | pin_sbagliato | bloccato | non_valido
-- "senza_pin": il nome esiste ma non ha ancora un PIN (anche i vecchi account con email): vale il primo
-- PIN scritto. 5 PIN sbagliati di fila bloccano quel nome per 15 minuti.
-- Maiuscole e spazi ai lati del nome non contano.
create or replace function public.controlla_nome(nick text, pin text)
returns text language plpgsql volatile security definer set search_path = public, extensions as $$
declare r record;
begin
  if char_length(trim(coalesce(nick, ''))) not between 2 and 30 or coalesce(pin, '') !~ '^[0-9]{4,8}$' then
    return 'non_valido';
  end if;
  select p.* into r from public.profiles p
   where lower(trim(p.nickname)) = lower(trim(nick)) and p.pin_hash is not null
   order by p.created_at, p.id limit 1 for update;
  if found then
    if r.bloccato_fino > now() then return 'bloccato'; end if;
    if r.pin_hash = crypt(pin, r.pin_hash) then
      update public.profiles set pin_errori = 0, bloccato_fino = null where id = r.id;
      return 'ok';
    end if;
    update public.profiles set
      bloccato_fino = case when r.pin_errori + 1 >= 5 then now() + interval '15 minutes' end,
      pin_errori = case when r.pin_errori + 1 >= 5 then 0 else r.pin_errori + 1 end
    where id = r.id;
    return 'pin_sbagliato';
  end if;
  if exists (select 1 from public.profiles p where lower(trim(p.nickname)) = lower(trim(nick)) and p.id is distinct from auth.uid()) then
    return 'senza_pin';
  end if;
  return 'nuovo';
end $$;
revoke all on function public.controlla_nome(text, text) from public;
grant execute on function public.controlla_nome(text, text) to anon, authenticated;

-- Riunisce in "dest" i profili con lo stesso nome rimasti senza PIN. Chi li usava passa a "dest".
create or replace function public._unisci(nick text, dest uuid)
returns void language plpgsql volatile security definer set search_path = public as $$
declare doppi uuid[];
begin
  select coalesce(array_agg(p.id), '{}') into doppi from public.profiles p
   where lower(trim(p.nickname)) = lower(trim(nick)) and p.id <> dest and p.pin_hash is null;
  update public.catches set user_id = dest where user_id = any(doppi);
  update public.shared_catches set user_id = dest where user_id = any(doppi);
  update public.accessi set profilo = dest where profilo = any(doppi);
  insert into public.accessi (user_id, profilo) select unnest(doppi), dest
    on conflict (user_id) do update set profilo = excluded.profilo;
  delete from public.profiles where id = any(doppi);
end $$;
revoke all on function public._unisci(text, uuid) from public, anon, authenticated;

-- Collega questo telefono al profilo con quel nome e quel PIN; se il nome è nuovo lo crea.
-- Esito come controlla_nome.
create or replace function public.entra_con_nome(nick text, pin text)
returns text language plpgsql volatile security definer set search_path = public, extensions as $$
declare io uuid := auth.uid(); n text := trim(coalesce(nick, '')); dest uuid; esito text;
begin
  if io is null then return 'non_valido'; end if;
  perform pg_advisory_xact_lock(hashtext('carniere:' || lower(n)));
  esito := public.controlla_nome(n, pin);
  if esito not in ('nuovo', 'ok', 'senza_pin') then return esito; end if;
  -- quello col PIN, altrimenti quello con più catture (il profilo appena nato per questo accesso è l'ultimo)
  select p.id into dest from public.profiles p
   where lower(trim(p.nickname)) = lower(n)
   order by (p.pin_hash is null), (select count(*) from public.catches c where c.user_id = p.id) desc, p.created_at, p.id
   limit 1;
  if dest is null then
    if exists (select 1 from public.profiles where id = io) then return 'non_valido'; end if;
    insert into public.profiles (id, nickname) values (io, n);
    dest := io;
  end if;
  update public.profiles set pin_hash = crypt(pin, gen_salt('bf')), pin_errori = 0, bloccato_fino = null
   where id = dest and pin_hash is null;
  insert into public.accessi (user_id, profilo) values (io, dest)
    on conflict (user_id) do update set profilo = excluded.profilo;
  perform public._unisci(n, dest);
  return esito;
end $$;
revoke all on function public.entra_con_nome(text, text) from public, anon;
grant execute on function public.entra_con_nome(text, text) to authenticated;

-- Cambia nome e/o PIN del profilo (PIN vuoto: resta quello di prima): ok | occupato | non_valido.
-- Non unisce mai due nomi diversi.
create or replace function public.salva_profilo(nick text, pin text)
returns text language plpgsql volatile security definer set search_path = public, extensions as $$
declare n text := trim(coalesce(nick, '')); nuovo_pin text := nullif(pin, ''); mio public.profiles; altri int; altri_pin int;
begin
  select * into mio from public.profiles where id = public.mio_profilo();
  if not found or char_length(n) not between 2 and 30 or nuovo_pin !~ '^[0-9]{4,8}$'
     or (nuovo_pin is null and mio.pin_hash is null) then return 'non_valido'; end if;
  perform pg_advisory_xact_lock(hashtext('carniere:' || lower(n)));
  select count(*), count(p.pin_hash) into altri, altri_pin from public.profiles p
   where lower(trim(p.nickname)) = lower(n) and p.id <> mio.id;
  if altri_pin > 0 or (altri > 0 and lower(trim(mio.nickname)) <> lower(n)) then return 'occupato'; end if;
  update public.profiles set nickname = n, pin_errori = 0, bloccato_fino = null,
    pin_hash = case when nuovo_pin is null then pin_hash else crypt(nuovo_pin, gen_salt('bf')) end
   where id = mio.id;
  perform public._unisci(n, mio.id);
  return 'ok';
end $$;
revoke all on function public.salva_profilo(text, text) from public, anon;
grant execute on function public.salva_profilo(text, text) to authenticated;

-- Chi ha condiviso catture: visibile anche prima di entrare, per toccare il proprio nome
drop function if exists public.soprannomi_community();
create function public.soprannomi_community()
returns table (nickname text, catture bigint, ultima timestamptz)
language sql stable security definer set search_path = public as $$
  select min(p.nickname), count(s.id), max(s.t)
  from public.profiles p join public.shared_catches s on s.user_id = p.id
  group by lower(trim(p.nickname))
  order by max(s.t) desc
  limit 300
$$;
revoke all on function public.soprannomi_community() from public;
grant execute on function public.soprannomi_community() to anon, authenticated;
