# Make

Static home page for the Make tools. No build step.

## Deploy
    firebase hosting:sites:create maketools --project makebytechd
    firebase deploy --only hosting --project makebytechd

If `maketools` is taken, pick another name and change "site" in firebase.json.

## Edit
Everything is in public/index.html.

## Admin portal (/admin)
API: `server/`, deployed on Render from `render.yaml`. Set `ADMIN_PASSWORD` (long and unique) and
`FIREBASE_SERVICE_ACCOUNT` (project makebytechd) in Render. Never commit them.
Keys are saved in Firestore `make_config/{site}`; clients must have no rule that allows it.
