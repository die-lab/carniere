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
    user_id = excluded.user_id, precise = excluded.precise, t = excluded.t, lat = excluded.lat, lon = excluded.lon,
    data = excluded.data, photo_path = excluded.photo_path, updated_at = now();
  return new;
end $$;
drop trigger if exists aggiorna_condivisa on public.catches;
create trigger aggiorna_condivisa after insert or update on public.catches
  for each row execute function public.aggiorna_condivisa();

-- ============================================================
-- Cambiare pescatore e pescare insieme
-- Regola: una cattura la passa solo chi ce l'ha nel diario; chi la riceve può ripassarla o cancellarla.
-- ============================================================
-- Catture passate: serve agli altri telefoni di chi le ha date, per toglierle dal diario
create table if not exists public.passaggi (
  cattura text not null,
  da uuid not null references public.profiles(id) on delete cascade,
  quando timestamptz not null default now(),
  primary key (cattura, da)
);
-- Uscite in comune: tutti i partecipanti le vedono con il punto esatto e correggono orari e dati
create table if not exists public.uscite (
  id text primary key check (char_length(id) between 6 and 64),
  user_id uuid not null references public.profiles(id) on delete cascade, -- chi decide i partecipanti
  inizio timestamptz not null,
  fine timestamptz not null check (fine > inizio),
  dati jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);
create table if not exists public.uscite_persone (
  uscita text not null references public.uscite(id) on delete cascade,
  profilo uuid not null references public.profiles(id) on delete cascade,
  primary key (uscita, profilo)
);
create index if not exists uscite_persone_idx on public.uscite_persone (profilo);
alter table public.passaggi enable row level security;
alter table public.uscite enable row level security;
alter table public.uscite_persone enable row level security;
revoke all on public.passaggi, public.uscite, public.uscite_persone from anon, authenticated;
-- nessuna policy: si leggono e si scrivono solo con le funzioni qui sotto

-- I pescatori che si possono scegliere: chi ha un PIN o almeno una cattura
create or replace function public.pescatori()
returns table (id uuid, nickname text)
language sql stable security definer set search_path = public as $$
  select distinct on (lower(trim(p.nickname))) p.id, p.nickname
  from public.profiles p
  where p.pin_hash is not null or exists (select 1 from public.catches c where c.user_id = p.id)
  order by lower(trim(p.nickname)), (p.pin_hash is null), (select count(*) from public.catches c where c.user_id = p.id) desc, p.created_at
$$;
revoke all on function public.pescatori() from public, anon;
grant execute on function public.pescatori() to authenticated;

-- Passa una mia cattura a un altro pescatore: ok | non_tua | non_valido
create or replace function public.passa_cattura(cattura text, a uuid)
returns text language plpgsql volatile security definer set search_path = public as $$
declare io uuid := public.mio_profilo(); di uuid;
begin
  if not exists (select 1 from public.profiles where id = io) or not exists (select 1 from public.profiles where id = a) then
    return 'non_valido';
  end if;
  select c.user_id into di from public.catches c where c.id = cattura for update;
  if di is null or di <> io then return 'non_tua'; end if;
  if a = io then return 'ok'; end if;
  update public.catches c set user_id = a, updated_at = now(),
    data = c.data || jsonb_build_object('da', (select nickname from public.profiles where id = io))
   where c.id = cattura;
  insert into public.passaggi (cattura, da) values (cattura, io)
    on conflict on constraint passaggi_pkey do update set quando = now();
  return 'ok';
end $$;
revoke all on function public.passa_cattura(text, uuid) from public, anon;
grant execute on function public.passa_cattura(text, uuid) to authenticated;

-- Catture che ho passato e che non sono tornate a me
create or replace function public.catture_passate()
returns jsonb language sql stable security definer set search_path = public as $$
  select coalesce(jsonb_agg(p.cattura), '[]'::jsonb) from public.passaggi p
   where p.da = public.mio_profilo()
     and not exists (select 1 from public.catches c where c.id = p.cattura and c.user_id = p.da)
$$;
revoke all on function public.catture_passate() from public, anon;
grant execute on function public.catture_passate() to authenticated;

-- Salva un'uscita in comune (o la passa, se fra le persone non ci sono io): ok | non_tua | non_valido.
-- I partecipanti correggono orari e dati; le persone le cambia solo chi l'ha creata.
create or replace function public.salva_uscita(uscita text, inizio timestamptz, fine timestamptz, dati jsonb, persone uuid[])
returns text language plpgsql volatile security definer set search_path = public as $$
#variable_conflict use_column
declare io uuid := public.mio_profilo(); u public.uscite; gente uuid[]; capo uuid;
begin
  select coalesce(array_agg(p.id), '{}') into gente from public.profiles p where p.id = any(salva_uscita.persone);
  if not exists (select 1 from public.profiles p where p.id = io) or cardinality(gente) not between 1 and 30
     or char_length(coalesce(salva_uscita.uscita, '')) not between 6 and 64
     or salva_uscita.fine is null or salva_uscita.inizio is null or salva_uscita.fine <= salva_uscita.inizio
     or salva_uscita.dati is null or octet_length(salva_uscita.dati::text) > 20000 then
    return 'non_valido';
  end if;
  capo := case when io = any(gente) then io else gente[1] end;
  select * into u from public.uscite x where x.id = salva_uscita.uscita for update;
  if not found then
    insert into public.uscite (id, user_id, inizio, fine, dati)
    values (salva_uscita.uscita, capo, salva_uscita.inizio, salva_uscita.fine, salva_uscita.dati);
  else
    if not exists (select 1 from public.uscite_persone p where p.uscita = u.id and p.profilo = io) then return 'non_tua'; end if;
    if u.user_id <> io then capo := u.user_id; end if;
    update public.uscite x set user_id = capo, inizio = salva_uscita.inizio, fine = salva_uscita.fine,
      dati = salva_uscita.dati, updated_at = now() where x.id = u.id;
    if u.user_id <> io then return 'ok'; end if;
    delete from public.uscite_persone p where p.uscita = u.id and p.profilo <> all(gente);
  end if;
  insert into public.uscite_persone (uscita, profilo) select salva_uscita.uscita, g from unnest(gente) g
    on conflict do nothing;
  return 'ok';
end $$;
revoke all on function public.salva_uscita(text, timestamptz, timestamptz, jsonb, uuid[]) from public, anon;
grant execute on function public.salva_uscita(text, timestamptz, timestamptz, jsonb, uuid[]) to authenticated;

-- Toglie un'uscita in comune dal mio diario: agli altri resta, e se l'avevo creata io passa a uno di loro
create or replace function public.lascia_uscita(quale text)
returns void language plpgsql volatile security definer set search_path = public as $$
declare io uuid := public.mio_profilo(); altro uuid;
begin
  perform 1 from public.uscite u where u.id = quale for update;
  delete from public.uscite_persone p where p.uscita = quale and p.profilo = io;
  if not found then return; end if;
  select p.profilo into altro from public.uscite_persone p where p.uscita = quale limit 1;
  if altro is null then delete from public.uscite u where u.id = quale;
  else update public.uscite u set user_id = altro where u.id = quale and u.user_id = io; end if;
end $$;
revoke all on function public.lascia_uscita(text) from public, anon;
grant execute on function public.lascia_uscita(text) to authenticated;

create or replace function public.mie_uscite()
returns jsonb language sql stable security definer set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object('id', u.id, 'by', u.user_id, 'start', u.inizio, 'end', u.fine, 'dati', u.dati,
    'people', (select jsonb_agg(jsonb_build_object('id', p.id, 'n', p.nickname) order by p.nickname)
               from public.uscite_persone x join public.profiles p on p.id = x.profilo where x.uscita = u.id))), '[]'::jsonb)
  from public.uscite u join public.uscite_persone io on io.uscita = u.id and io.profilo = public.mio_profilo()
$$;
revoke all on function public.mie_uscite() from public, anon;
grant execute on function public.mie_uscite() to authenticated;

-- La foto è mia? Nella mia cartella, o di una cattura che mi hanno passato
create or replace function public.mia_foto(percorso text)
returns boolean language sql stable security definer set search_path = public as $$
  select public.mia_cartella(split_part(percorso, '/', 1)) or exists (
    select 1 from public.catches c where c.user_id = public.mio_profilo() and c.id || '.jpg' = split_part(percorso, '/', 2))
$$;
revoke all on function public.mia_foto(text) from public, anon;
grant execute on function public.mia_foto(text) to authenticated;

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
  using (bucket_id = 'foto' and public.mia_foto(name));
drop policy if exists "leggi le tue foto" on storage.objects;
create policy "leggi le tue foto" on storage.objects
  for select to authenticated
  using (bucket_id = 'foto' and public.mia_foto(name));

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
  update public.uscite set user_id = dest where user_id = any(doppi);
  insert into public.uscite_persone (uscita, profilo) select distinct uscita, dest from public.uscite_persone where profilo = any(doppi)
    on conflict do nothing;
  insert into public.passaggi (cattura, da) select distinct cattura, dest from public.passaggi where da = any(doppi)
    on conflict do nothing;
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
