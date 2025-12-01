import https from "https";

const ip = "8.8.8.8"; // Google
// const ip = "2800:3f0:4001:81e::2004"; // Example IPv6

const fetchRdap = (ip: string) => {
  const url = `https://rdap.arin.net/registry/ip/${ip}`;

  https
    .get(url, (res) => {
      if (
        res.statusCode === 301 ||
        res.statusCode === 302 ||
        res.statusCode === 307
      ) {
        const redirectUrl = res.headers.location;
        console.log(`Redirecting to: ${redirectUrl}`);
        if (redirectUrl) {
          https.get(redirectUrl, (res2) => {
            let data = "";
            res2.on("data", (chunk) => (data += chunk));
            res2.on("end", () => {
              try {
                const json = JSON.parse(data);
                console.log("Name:", json.name);
                // Try to find organization
                const entities = json.entities || [];
                entities.forEach((e: any) => {
                  if (e.vcardArray) {
                    const vcard = e.vcardArray[1];
                    const fn = vcard.find((item: any) => item[0] === "fn");
                    if (fn) console.log("Org:", fn[3]);
                  }
                });
              } catch (e) {
                console.error("Error parsing JSON", e);
              }
            });
          });
        }
        return;
      }

      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => {
        console.log(data);
      });
    })
    .on("error", (e) => {
      console.error(e);
    });
};

fetchRdap(ip);
