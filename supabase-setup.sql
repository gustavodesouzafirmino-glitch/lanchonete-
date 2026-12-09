create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  role text not null default 'inactive' check (role in ('admin', 'employee', 'inactive')),
  created_at timestamptz not null default now()
);

create or replace function public.handle_new_user_profile()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, email, role)
  values (new.id, new.email, 'inactive')
  on conflict (id) do update set email = excluded.email;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created_profile on auth.users;
create trigger on_auth_user_created_profile
after insert on auth.users
for each row execute procedure public.handle_new_user_profile();

create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.profiles
    where id = (select auth.uid())
      and role = 'admin'
  );
$$;

create or replace function public.is_active_user()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.profiles
    where id = (select auth.uid())
      and role in ('admin', 'employee')
  );
$$;

revoke all on function public.is_admin() from public;
revoke all on function public.is_active_user() from public;
grant execute on function public.is_admin() to authenticated;
grant execute on function public.is_active_user() to authenticated;

create table if not exists public.products (
  id text primary key,
  code text,
  name text not null,
  price numeric(12, 2) not null check (price > 0),
  image_url text not null default '',
  created_at timestamptz not null default now()
);

create unique index if not exists products_code_unique_idx
  on public.products (lower(btrim(code)))
  where nullif(btrim(code), '') is not null;

create table if not exists public.sales (
  id text primary key,
  items jsonb not null check (jsonb_typeof(items) = 'array'),
  payments jsonb not null check (jsonb_typeof(payments) = 'array'),
  total numeric(12, 2) not null check (total >= 0),
  amount_paid numeric(12, 2) not null check (amount_paid >= 0),
  created_at timestamptz not null default now(),
  created_by uuid not null default auth.uid() references public.profiles(id)
);

alter table public.profiles enable row level security;
alter table public.products enable row level security;
alter table public.sales enable row level security;

grant select on public.profiles to authenticated;
grant select, insert, update, delete on public.products to authenticated;
grant select, insert, delete on public.sales to authenticated;

drop policy if exists "Users read own profile or admins read all" on public.profiles;
create policy "Users read own profile or admins read all"
  on public.profiles for select to authenticated
  using (id = (select auth.uid()) or (select public.is_admin()));

drop policy if exists "Authenticated users read products" on public.products;
create policy "Authenticated users read products"
  on public.products for select to authenticated
  using ((select public.is_active_user()));

drop policy if exists "Admins insert products" on public.products;
create policy "Admins insert products"
  on public.products for insert to authenticated
  with check ((select public.is_admin()));

drop policy if exists "Admins update products" on public.products;
create policy "Admins update products"
  on public.products for update to authenticated
  using ((select public.is_admin()))
  with check ((select public.is_admin()));

drop policy if exists "Admins delete products" on public.products;
create policy "Admins delete products"
  on public.products for delete to authenticated
  using ((select public.is_admin()));

drop policy if exists "Users read own sales or admins read all" on public.sales;
create policy "Users read own sales or admins read all"
  on public.sales for select to authenticated
  using (
    (created_by = (select auth.uid()) and (select public.is_active_user()))
    or (select public.is_admin())
  );

drop policy if exists "Employees and admins create sales" on public.sales;
create policy "Employees and admins create sales"
  on public.sales for insert to authenticated
  with check (
    created_by = (select auth.uid())
    and (select public.is_active_user())
  );

drop policy if exists "Admins delete sales" on public.sales;
create policy "Admins delete sales"
  on public.sales for delete to authenticated
  using ((select public.is_admin()));

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'product-photos',
  'product-photos',
  true,
  5242880,
  array['image/jpeg', 'image/png', 'image/webp']
)
on conflict (id) do update
set public = excluded.public,
    file_size_limit = excluded.file_size_limit,
    allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "Admins upload product photos" on storage.objects;
create policy "Admins upload product photos"
  on storage.objects for insert to authenticated
  with check (bucket_id = 'product-photos' and (select public.is_admin()));

drop policy if exists "Admins update product photos" on storage.objects;
create policy "Admins update product photos"
  on storage.objects for update to authenticated
  using (bucket_id = 'product-photos' and (select public.is_admin()))
  with check (bucket_id = 'product-photos' and (select public.is_admin()));

drop policy if exists "Admins delete product photos" on storage.objects;
create policy "Admins delete product photos"
  on storage.objects for delete to authenticated
  using (bucket_id = 'product-photos' and (select public.is_admin()));
