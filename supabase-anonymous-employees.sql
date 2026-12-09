create or replace function public.handle_new_user_profile()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, email, role)
  values (
    new.id,
    new.email,
    case when coalesce(new.is_anonymous, false) then 'employee' else 'inactive' end
  )
  on conflict (id) do update set email = excluded.email;
  return new;
end;
$$;
