alter table public.sales
  alter column created_by drop not null;

update storage.buckets
set allowed_mime_types = array['image/jpeg', 'image/png', 'image/webp', 'image/gif']
where id = 'product-photos';

create table if not exists public.admin_login_attempts (
  ip_hash text primary key,
  window_started_at timestamptz not null default now(),
  attempts integer not null default 0
);

alter table public.admin_login_attempts enable row level security;
revoke all on public.admin_login_attempts from public, anon, authenticated;
grant all on public.admin_login_attempts to service_role;

create or replace function public.check_admin_login_rate_limit(p_ip_hash text, p_record_failure boolean default false)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  attempt_count integer;
begin
  insert into public.admin_login_attempts as existing (ip_hash, window_started_at, attempts)
  values (p_ip_hash, pg_catalog.now(), case when p_record_failure then 1 else 0 end)
  on conflict (ip_hash) do update
  set window_started_at = case
        when existing.window_started_at < pg_catalog.now() - interval '15 minutes'
          then pg_catalog.now()
        else existing.window_started_at
      end,
      attempts = case
        when existing.window_started_at < pg_catalog.now() - interval '15 minutes'
          then case when p_record_failure then 1 else 0 end
        else existing.attempts + case when p_record_failure then 1 else 0 end
      end
  returning attempts into attempt_count;

  return attempt_count < 10;
end;
$$;

revoke all on function public.check_admin_login_rate_limit(text, boolean) from public, anon, authenticated;
grant execute on function public.check_admin_login_rate_limit(text, boolean) to service_role;
