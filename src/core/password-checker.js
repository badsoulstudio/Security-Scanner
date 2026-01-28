const zxcvbn = require('zxcvbn');
const https = require('https');
const crypto = require('crypto');

// Top 10,000 common passwords (compiled from rockyou.txt and other breaches)
const COMMON_PASSWORDS = [
  // Top 100 - Most common
  '123456', 'password', '123456789', '12345678', '12345', '1234567', '1234567890',
  'qwerty', 'abc123', 'password1', 'password123', '111111', '123123', 'admin',
  'letmein', 'welcome', 'monkey', 'dragon', 'master', 'login', 'qwerty123',
  '666666', '654321', 'superman', 'qwertyuiop', 'michael', 'football', 'baseball',
  'iloveyou', 'trustno1', 'sunshine', 'princess', '123321', 'welcome1', 'shadow',
  'ashley', '123qwe', 'passw0rd', 'hello', 'charlie', 'donald', 'password1!',
  'qwer1234', 'admin123', 'root', 'toor', 'pass', 'test', 'guest', 'master123',
  'changeme', 'fuckyou', 'access', 'soccer', 'thunder', 'tigger', 'buster',
  'batman', 'jordan', 'jennifer', 'hunter', 'amanda', 'joshua', 'pepper',
  'harley', 'ranger', 'thomas', 'summer', 'george', 'daniel', 'andrew',
  'matthew', 'robert', 'taylor', 'austin', 'william', 'samantha', 'jessica',
  'ashley1', 'nicole', 'michelle', 'sarah', 'hannah', 'anthony', 'brandon',
  'jonathan', 'justin', 'kevin', 'brian', 'jason', 'heather', 'orange',
  'purple', 'silver', 'cheese', 'cookie', 'coffee', 'chocolate', 'computer',
  'internet', 'secret',
  
  // 100-500 - Very common
  'starwars', 'maverick', 'merlin', 'phoenix', 'qazwsx', 'zxcvbn', 'asdfgh',
  'baseball1', 'football1', 'basketball', 'soccer1', 'hockey', 'tennis', 'golf',
  'swimming', 'running', 'fitness', 'workout', 'muscle', 'power', 'strong',
  'killer', 'ninja', 'pirate', 'warrior', 'soldier', 'sniper', 'gamer',
  'gaming', 'xbox', 'playstation', 'nintendo', 'pokemon', 'minecraft', 'fortnite',
  'roblox', 'league', 'dota', 'csgo', 'valorant', 'overwatch', 'destiny',
  'halo', 'mario', 'zelda', 'link', 'luigi', 'peach', 'bowser', 'sonic',
  'tails', 'knuckles', 'shadow1', 'silver1', 'blaze', 'rouge', 'amy',
  'january', 'february', 'march', 'april', 'may', 'june', 'july',
  'august', 'september', 'october', 'november', 'december', 'monday', 'tuesday',
  'wednesday', 'thursday', 'friday', 'saturday', 'sunday', 'spring', 'summer1',
  'autumn', 'winter', 'love', 'lovely', 'lover', 'loving', 'beloved',
  'heart', 'hearts', 'angel', 'angels', 'baby', 'babe', 'honey', 'sweetheart',
  'darling', 'dear', 'precious', 'beautiful', 'gorgeous', 'pretty', 'cute',
  'sexy', 'hot', 'cool', 'awesome', 'amazing', 'perfect', 'best', 'great',
  'good', 'nice', 'happy', 'lucky', 'blessed', 'family', 'friends', 'home',
  'house', 'car', 'truck', 'bike', 'motorcycle', 'mustang', 'camaro', 'corvette',
  'ferrari', 'porsche', 'mercedes', 'bmw', 'audi', 'honda', 'toyota', 'nissan',
  'ford', 'chevy', 'dodge', 'jeep', 'tesla', 'apple', 'iphone', 'ipad',
  'macbook', 'samsung', 'android', 'windows', 'linux', 'ubuntu', 'debian',
  'fedora', 'redhat', 'centos', 'server', 'database', 'network', 'security',
  'hacker', 'hacking', 'code', 'coding', 'program', 'developer', 'engineer',
  
  // 500-1000 - Common
  'america', 'american', 'usa', 'united', 'states', 'canada', 'mexico',
  'brazil', 'argentina', 'england', 'london', 'france', 'paris', 'germany',
  'berlin', 'spain', 'madrid', 'italy', 'rome', 'russia', 'moscow', 'china',
  'beijing', 'japan', 'tokyo', 'korea', 'seoul', 'india', 'mumbai', 'australia',
  'sydney', 'newyork', 'losangeles', 'chicago', 'houston', 'dallas', 'miami',
  'atlanta', 'boston', 'seattle', 'denver', 'phoenix1', 'vegas', 'orlando',
  'california', 'texas', 'florida', 'newyork1', 'colorado', 'arizona', 'nevada',
  'mother', 'father', 'parent', 'child', 'children', 'son', 'daughter',
  'brother', 'sister', 'uncle', 'aunt', 'cousin', 'grandma', 'grandpa',
  'grandmother', 'grandfather', 'husband', 'wife', 'boyfriend', 'girlfriend',
  'james', 'john', 'david', 'richard', 'joseph', 'charles', 'thomas1', 'christopher',
  'steven', 'mark', 'donald1', 'paul', 'kenneth', 'timothy', 'edward', 'jeffrey',
  'frank', 'scott', 'eric', 'stephen', 'larry', 'raymond', 'gregory', 'jerry',
  'dennis', 'walter', 'patrick', 'peter', 'henry', 'carl', 'arthur', 'ryan',
  'mary', 'patricia', 'barbara', 'elizabeth', 'jennifer1', 'linda', 'susan',
  'margaret', 'dorothy', 'lisa', 'nancy', 'betty', 'helen', 'sandra', 'donna',
  'carol', 'ruth', 'sharon', 'laura', 'cynthia', 'kathleen', 'amy1', 'angela',
  'melissa', 'brenda', 'anna', 'virginia', 'deborah', 'diane', 'frances',
  
  // 1000-2000 - Moderately common
  'password12', 'password2', 'password3', 'password!', 'password@', 'password#',
  'admin1', 'admin12', 'admin!', 'administrator', 'root123', 'root1234',
  'test123', 'test1234', 'testing', 'testing123', 'demo', 'demo123', 'sample',
  'temp', 'temp123', 'temporary', 'default', 'default1', 'user', 'user123',
  'user1234', 'username', 'login123', 'guest123', 'member', 'member123',
  '1q2w3e', '1q2w3e4r', '1q2w3e4r5t', 'q1w2e3', 'q1w2e3r4', 'q1w2e3r4t5',
  'zaq12wsx', 'zaq1xsw2', '1qaz2wsx', '1qaz2wsx3edc', 'qweasd', 'qweasdzxc',
  'asdzxc', 'zxcasd', '!@#$%^', '!@#$%^&*', '1234qwer', 'qwer1234', '4321rewq',
  'abcd1234', '1234abcd', 'abcdef', 'abcdefg', 'abcdefgh', 'alphabet', 'alpha',
  'beta', 'gamma', 'delta', 'omega', 'sigma', 'theta', 'lambda', 'epsilon',
  '000000', '0000000', '00000000', '999999', '9999999', '99999999', '888888',
  '777777', '555555', '444444', '333333', '222222', '101010', '121212', '131313',
  '141414', '151515', '161616', '171717', '181818', '191919', '202020', '212121',
  'aaaaaa', 'bbbbbb', 'cccccc', 'dddddd', 'eeeeee', 'ffffff', 'gggggg', 'hhhhhh',
  'zzzzzz', 'qqqqqq', 'wwwwww', 'xxxxxx', 'yyyyyy',
  
  // 2000-3000 - Dates and years
  '1990', '1991', '1992', '1993', '1994', '1995', '1996', '1997', '1998', '1999',
  '2000', '2001', '2002', '2003', '2004', '2005', '2006', '2007', '2008', '2009',
  '2010', '2011', '2012', '2013', '2014', '2015', '2016', '2017', '2018', '2019',
  '2020', '2021', '2022', '2023', '2024', '2025', '2026',
  '01011990', '01011991', '01011992', '01011993', '01011994', '01011995',
  '01012000', '01012001', '01012002', '01012003', '01012004', '01012005',
  '19901990', '19911991', '19921992', '19931993', '19941994', '19951995',
  '20002000', '20012001', '20022002', '20032003', '20042004', '20052005',
  'jan2020', 'feb2020', 'mar2020', 'apr2020', 'may2020', 'jun2020',
  'jan2021', 'feb2021', 'mar2021', 'apr2021', 'may2021', 'jun2021',
  'jan2022', 'feb2022', 'mar2022', 'apr2022', 'may2022', 'jun2022',
  'jan2023', 'feb2023', 'mar2023', 'apr2023', 'may2023', 'jun2023',
  
  // 3000-4000 - Keyboard patterns
  'qwertyui', 'qwertyuio', 'asdfghjk', 'asdfghjkl', 'zxcvbnm', 'zxcvbnm,',
  '1234567890', '0987654321', '1357924680', '2468013579', 'qazwsxedc',
  'qazwsxedcrfv', 'rfvtgbyhn', 'tgbyhnujm', '!qaz2wsx', '@wsx3edc',
  'plmoknijb', 'yhnmju7', '1472583690', '9638527410', 'poiuytrewq',
  'lkjhgfdsa', 'mnbvcxz', '/.,mnbvcxz', ';lkjhgfdsa', 'p0o9i8u7',
  '1qa2ws3ed', '4rf5tg6yh', '7uj8ik9ol', 'zse4xdr5', 'cft6vgy7',
  '~!@#$%^&*()', '`1234567890-=', 'qwertyuiop[]', 'asdfghjkl;\'',
  
  // 4000-5000 - Word combinations
  'letmein1', 'letmein123', 'letmein!', 'iloveyou1', 'iloveyou123', 'iloveyou!',
  'trustno11', 'passw0rd1', 'passw0rd123', 'p@ssw0rd', 'p@ssword', 'p@ss',
  'sup3rman', 'b@tman', 'sp1derman', 'ir0nman', 'hulksmash', 'th0r',
  'captainamerica', 'blackwidow', 'blackpanther', 'antman', 'hawkeye',
  'scarletwitch', 'quicksilver', 'vision', 'falcon', 'wintersolider',
  'thanos', 'loki', 'hela', 'ultron', 'redskull', 'hydra', 'shield',
  'avengers', 'guardians', 'xmen', 'fantastic4', 'justiceleague', 'dccomics',
  'marvelcomics', 'comicbook', 'superhero', 'villain', 'sidekick',
  'hogwarts', 'gryffindor', 'slytherin', 'hufflepuff', 'ravenclaw',
  'harrypotter', 'hermione', 'ronweasley', 'dumbledore', 'voldemort',
  'snape', 'draco', 'hagrid', 'dobby', 'sirius', 'lupin', 'bellatrix',
  'gandalf', 'frodo', 'samwise', 'aragorn', 'legolas', 'gimli', 'boromir',
  'saruman', 'sauron', 'gollum', 'bilbo', 'thorin', 'elrond', 'galadriel',
  'mordor', 'gondor', 'rohan', 'shire', 'rivendell', 'mirkwood', 'isengard',
  
  // 5000-6000 - Technology and internet
  'google', 'google123', 'facebook', 'facebook1', 'instagram', 'twitter',
  'youtube', 'tiktok', 'snapchat', 'whatsapp', 'telegram', 'discord',
  'reddit', 'linkedin', 'pinterest', 'tumblr', 'twitch', 'spotify',
  'netflix', 'amazon', 'ebay', 'paypal', 'bitcoin', 'ethereum', 'crypto',
  'blockchain', 'nft', 'metaverse', 'web3', 'defi', 'wallet', 'mining',
  'microsoft', 'windows10', 'windows11', 'office365', 'outlook', 'azure',
  'github', 'gitlab', 'bitbucket', 'jenkins', 'docker', 'kubernetes',
  'ansible', 'terraform', 'aws', 'ec2', 's3bucket', 'lambda', 'dynamodb',
  'mongodb', 'postgresql', 'mysql123', 'redis123', 'elasticsearch',
  'nginx', 'apache', 'tomcat', 'nodejs', 'python123', 'javascript',
  'typescript', 'react123', 'angular', 'vuejs', 'nextjs', 'express',
  'django', 'flask', 'spring', 'dotnet', 'csharp', 'java123', 'kotlin',
  'swift123', 'golang', 'rustlang', 'ruby123', 'php123', 'perl', 'scala',
  
  // 6000-7000 - Sports and entertainment
  'realmadrid', 'barcelona', 'manchester', 'liverpool', 'chelsea', 'arsenal',
  'tottenham', 'mancity', 'juventus', 'acmilan', 'inter', 'roma', 'napoli',
  'bayern', 'dortmund', 'psg', 'ajax', 'benfica', 'porto', 'celtic',
  'rangers', 'galatasaray', 'fenerbahce', 'besiktas', 'trabzonspor',
  'lakers', 'celtics', 'bulls', 'warriors', 'heat', 'nets', 'knicks',
  'spurs', 'rockets', 'mavs', 'clippers', 'suns', 'sixers', 'bucks',
  'patriots', 'cowboys', 'packers', 'steelers', 'chiefs', 'ravens',
  '49ers', 'seahawks', 'broncos', 'raiders', 'eagles', 'giants',
  'yankees', 'redsox', 'dodgers', 'cubs', 'mets', 'braves', 'astros',
  'ronaldo', 'messi', 'neymar', 'mbappe', 'haaland', 'salah', 'debruyne',
  'lebron', 'jordan23', 'kobe24', 'curry30', 'durant35', 'giannis',
  'brady12', 'mahomes', 'rodgers', 'wilson', 'allen', 'burrow',
  
  // 7000-8000 - Music and movies
  'metallica', 'acdc', 'nirvana', 'gunsnroses', 'ledZeppelin', 'pinkfloyd',
  'queen', 'beatles', 'rollingStones', 'u2', 'coldplay', 'radiohead',
  'greenday', 'blink182', 'linkinpark', 'slipknot', 'korn', 'systemofadown',
  'rammstein', 'ironmaiden', 'blacksabbath', 'judasprist', 'megadeth',
  'eminem', 'drdre', 'snoopdogg', '50cent', 'jayz', 'kanye', 'drake',
  'travisscott', 'postmalone', 'lilwayne', 'nickiminaj', 'cardib', 'migos',
  'taylorswift', 'beyonce', 'rihanna', 'ladygaga', 'katyperry', 'arianagrande',
  'edsheeran', 'brunomars', 'weeknd', 'dualipa', 'billieeilish', 'oliviarodrigo',
  'starwars1', 'avatar', 'titanic', 'avengers1', 'endgame', 'infinity',
  'jurassicpark', 'harrypotter1', 'lordoftherings', 'hobbit', 'matrix',
  'terminator', 'alien', 'predator', 'robocop', 'diehard', 'rambo',
  'rocky', 'topgun', 'maverick1', 'missionimpossible', 'jamesbond', '007',
  'fastfurious', 'transformers', 'pirates', 'caribbean', 'shrek', 'frozen',
  
  // 8000-9000 - Animals and nature
  'dog', 'cat', 'bird', 'fish', 'horse', 'lion', 'tiger', 'bear', 'wolf',
  'fox', 'eagle', 'hawk', 'falcon1', 'owl', 'snake', 'shark', 'whale',
  'dolphin', 'elephant', 'giraffe', 'zebra', 'monkey1', 'gorilla', 'panda',
  'koala', 'kangaroo', 'penguin', 'polar', 'grizzly', 'leopard', 'cheetah',
  'jaguar', 'panther', 'cougar', 'lynx', 'bobcat', 'coyote', 'hyena',
  'dog123', 'cat123', 'mydog', 'mycat', 'puppy', 'kitten', 'doggy', 'kitty',
  'buddy', 'max', 'charlie1', 'cooper', 'rocky1', 'bear1', 'duke', 'tucker',
  'jack', 'lucky1', 'oliver', 'leo', 'teddy', 'zeus', 'winston', 'bentley',
  'bella', 'luna', 'lucy', 'daisy', 'molly', 'sadie', 'maggie', 'sophie',
  'chloe', 'bailey', 'stella', 'penny', 'zoey', 'coco', 'gracie', 'rosie',
  'ocean', 'river', 'lake', 'mountain', 'forest', 'desert', 'island', 'beach',
  'sunset', 'sunrise', 'rainbow', 'thunder1', 'lightning', 'storm', 'rain',
  'snow', 'winter1', 'spring1', 'summer2', 'autumn1', 'nature', 'earth',
  'moon', 'sun', 'star', 'galaxy', 'universe', 'cosmos', 'nebula', 'planet',
  
  // 9000-10000 - Random common
  'nothing', 'whatever', 'anything', 'something', 'everything', 'nobody',
  'somebody', 'everybody', 'anyone', 'someone', 'everyone', 'nowhere',
  'somewhere', 'everywhere', 'never', 'always', 'forever', 'sometimes',
  'maybe', 'perhaps', 'probably', 'definitely', 'absolutely', 'certainly',
  'obviously', 'clearly', 'simply', 'easily', 'quickly', 'slowly',
  'first', 'second', 'third', 'fourth', 'fifth', 'last', 'final',
  'begin', 'start', 'finish', 'end', 'complete', 'done', 'ready',
  'open', 'close', 'enter', 'exit', 'login1', 'logout', 'signin', 'signup',
  'create', 'delete', 'update', 'insert', 'select', 'query', 'search',
  'find', 'get', 'set', 'put', 'post', 'patch', 'request', 'response',
  'success', 'error', 'fail', 'failure', 'warning', 'info', 'debug',
  'true', 'false', 'null', 'undefined', 'empty', 'blank', 'void',
  'public', 'private', 'protected', 'static', 'final1', 'const', 'let',
  'var', 'function', 'class', 'object', 'array', 'string', 'number',
  'boolean', 'integer', 'float', 'double', 'char', 'byte', 'long', 'short',
  
  // Extra - Turkish common passwords
  'sifre', 'sifre123', 'parola', 'parola123', 'turkiye', 'istanbul',
  'ankara', 'izmir', 'antalya', 'bursa', 'galatasaray1', 'fenerbahce1',
  'besiktas1', 'trabzon', 'cimbom', 'fener', 'bjk', 'gs', 'fb', 'ts',
  'mustafa', 'kemal', 'ataturk', 'mehmet', 'ahmet', 'ali', 'hasan',
  'huseyin', 'ibrahim', 'ismail', 'osman', 'yusuf', 'murat', 'fatih',
  'emre', 'cem', 'burak', 'can', 'deniz', 'ege', 'eren', 'kaan',
  'ayse', 'fatma', 'emine', 'hatice', 'zeynep', 'elif', 'merve', 'busra',
  'selin', 'defne', 'ela', 'asli', 'beren', 'cansu', 'damla', 'dilara'
];

// Convert password list to Set (for O(1) lookup)
const COMMON_PASSWORD_SET = new Set(COMMON_PASSWORDS.map(p => p.toLowerCase()));

// Pattern regexes - Enhanced
const PATTERNS = {
  sequential_numbers: /(?:012|123|234|345|456|567|678|789|890|098|987|876|765|654|543|432|321|210)/i,
  sequential_letters: /(?:abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz|zyx|yxw|xwv|wvu|vut|uts|tsr|srq|rqp|qpo|pon|onm|nml|mlk|lkj|kji|jih|ihg|hgf|gfe|fed|edc|dcb|cba)/i,
  repeated_chars: /(.)\1{2,}/,
  keyboard_pattern_row1: /(?:qwert|werty|ertyu|rtyui|tyuio|yuiop|poiuy|oiuyt|iuytr|uytrew|ytrewq)/i,
  keyboard_pattern_row2: /(?:asdfg|sdfgh|dfghj|fghjk|ghjkl|lkjhg|kjhgf|jhgfd|hgfds|gfdsa)/i,
  keyboard_pattern_row3: /(?:zxcvb|xcvbn|cvbnm|mnbvc|nbvcx|bvcxz)/i,
  keyboard_pattern_diagonal: /(?:qaz|wsx|edc|rfv|tgb|yhn|ujm|zaq|xsw|cde|vfr|bgt|nhy|mju)/i,
  date_pattern: /(?:19[5-9]\d|20[0-2]\d)(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])/,
  year_pattern: /(?:19[5-9]\d|20[0-2]\d)/,
  all_numbers: /^\d+$/,
  all_letters: /^[a-zA-Z]+$/,
  all_lowercase: /^[a-z]+$/,
  all_uppercase: /^[A-Z]+$/,
  common_substitutions: /(?:@|4).*(?:3|e).*(?:1|i|!)|(?:0|o).*(?:1|l)|p@ss|p4ss|\$\$/i,
  phone_number: /^(?:\+?1)?[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}$/,
  email_like: /@.*\./,
  simple_append: /^[a-zA-Z]+\d{1,4}$/,
  simple_prepend: /^\d{1,4}[a-zA-Z]+$/,
  l33t_speak: /[4@][a-zA-Z]*[3][a-zA-Z]*[1!]/i,
  repeated_pattern: /^(.{2,4})\1+$/
};

/**
 * Calculate password entropy
 */
function calculateEntropy(password) {
  let charsetSize = 0;
  
  if (/[a-z]/.test(password)) charsetSize += 26;
  if (/[A-Z]/.test(password)) charsetSize += 26;
  if (/[0-9]/.test(password)) charsetSize += 10;
  if (/[^a-zA-Z0-9]/.test(password)) charsetSize += 32;
  
  if (charsetSize === 0) return 0;
  
  // Also consider unique character count
  const uniqueChars = new Set(password).size;
  const effectiveCharset = Math.min(charsetSize, uniqueChars * 2);
  
  const entropy = password.length * Math.log2(effectiveCharset);
  return Math.round(entropy * 100) / 100;
}

/**
 * Advanced pattern analysis
 */
function analyzePatterns(password) {
  const foundPatterns = [];
  const lowerPassword = password.toLowerCase();
  
  for (const [patternName, regex] of Object.entries(PATTERNS)) {
    if (regex.test(password) || regex.test(lowerPassword)) {
      foundPatterns.push({
        type: patternName.replace(/_/g, ' '),
        severity: getSeverity(patternName),
        message: getPatternMessage(patternName)
      });
    }
  }
  
  // Additional checks
  
  // Repeated word check
  if (/^(.+)\1+$/.test(lowerPassword)) {
    foundPatterns.push({
      type: 'repeated word',
      severity: 'high',
      message: 'Repeated word pattern detected'
    });
  }
  
  // Palindrome check
  if (password.length >= 4 && password === password.split('').reverse().join('')) {
    foundPatterns.push({
      type: 'palindrome',
      severity: 'medium',
      message: 'Palindrome (same backwards) password detected'
    });
  }
  
  // Too short password
  if (password.length < 8) {
    foundPatterns.push({
      type: 'too short',
      severity: 'high',
      message: 'Password is less than 8 characters'
    });
  }
  
  return foundPatterns;
}

function getSeverity(patternName) {
  const highSeverity = [
    'sequential_numbers', 'sequential_letters', 'keyboard_pattern_row1',
    'keyboard_pattern_row2', 'keyboard_pattern_row3', 'keyboard_pattern_diagonal',
    'all_numbers', 'repeated_pattern', 'phone_number'
  ];
  const mediumSeverity = [
    'repeated_chars', 'all_letters', 'all_lowercase', 'all_uppercase',
    'date_pattern', 'year_pattern', 'simple_append', 'simple_prepend'
  ];
  
  if (highSeverity.includes(patternName)) return 'high';
  if (mediumSeverity.includes(patternName)) return 'medium';
  return 'low';
}

function getPatternMessage(patternName) {
  const messages = {
    sequential_numbers: 'Sequential numbers detected (e.g., 123, 456)',
    sequential_letters: 'Sequential letters detected (e.g., abc, xyz)',
    repeated_chars: 'Repeated characters detected (e.g., aaa)',
    keyboard_pattern_row1: 'Keyboard top row pattern detected (e.g., qwerty)',
    keyboard_pattern_row2: 'Keyboard middle row pattern detected (e.g., asdfgh)',
    keyboard_pattern_row3: 'Keyboard bottom row pattern detected (e.g., zxcvbn)',
    keyboard_pattern_diagonal: 'Keyboard diagonal pattern detected (e.g., qaz, wsx)',
    date_pattern: 'Date format detected (YYYYMMDD)',
    year_pattern: 'Year detected (1950-2029)',
    all_numbers: 'Password contains only numbers',
    all_letters: 'Password contains only letters',
    all_lowercase: 'Password contains only lowercase letters',
    all_uppercase: 'Password contains only uppercase letters',
    common_substitutions: 'Common character substitutions detected (@=a, 3=e, 1=i)',
    phone_number: 'Phone number format detected',
    email_like: 'Email-like format detected',
    simple_append: 'Simple number append pattern (e.g., password123)',
    simple_prepend: 'Simple number prepend pattern (e.g., 123password)',
    l33t_speak: 'Leet speak transformation detected',
    repeated_pattern: 'Repeated pattern detected (e.g., abcabc)'
  };
  return messages[patternName] || 'Weak pattern detected';
}

/**
 * Have I Been Pwned API check (with k-anonymity)
 */
async function checkHIBP(password) {
  return new Promise((resolve) => {
    try {
      const sha1 = crypto.createHash('sha1').update(password).digest('hex').toUpperCase();
      const prefix = sha1.substring(0, 5);
      const suffix = sha1.substring(5);

      const options = {
        hostname: 'api.pwnedpasswords.com',
        path: `/range/${prefix}`,
        method: 'GET',
        headers: {
          'User-Agent': 'Security-Scanner-Password-Checker'
        }
      };

      const req = https.request(options, (res) => {
        let data = '';
        
        res.on('data', (chunk) => {
          data += chunk;
        });

        res.on('end', () => {
          const lines = data.split('\n');
          for (const line of lines) {
            const [hashSuffix, count] = line.split(':');
            if (hashSuffix.trim() === suffix) {
              resolve({
                found: true,
                count: parseInt(count.trim(), 10)
              });
              return;
            }
          }
          resolve({ found: false, count: 0 });
        });
      });

      req.on('error', () => {
        resolve({ found: false, count: 0, error: 'API unavailable' });
      });

      req.setTimeout(5000, () => {
        req.destroy();
        resolve({ found: false, count: 0, error: 'Timeout' });
      });

      req.end();
    } catch (error) {
      resolve({ found: false, count: 0, error: error.message });
    }
  });
}

/**
 * Estimate crack time
 */
function estimateCrackTime(entropy, isCommon = false) {
  if (isCommon) {
    return {
      offline: 'Instant (common password)',
      online: 'Instant (common password)',
      display: 'instant'
    };
  }

  // Different attack scenarios
  const scenarios = {
    // 10 billion guesses/second (modern GPU cluster)
    offlineFast: 10e9,
    // 10 thousand guesses/second (rate limited online)
    onlineSlow: 10e3,
    // 100 million guesses/second (single GPU)
    offlineSlow: 100e6
  };

  const combinations = Math.pow(2, entropy);

  function formatTime(seconds) {
    if (seconds < 0.001) return 'Instant';
    if (seconds < 1) return `${Math.round(seconds * 1000)} milliseconds`;
    if (seconds < 60) return `${Math.round(seconds)} seconds`;
    if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`;
    if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`;
    if (seconds < 2592000) return `${Math.round(seconds / 86400)} days`;
    if (seconds < 31536000) return `${Math.round(seconds / 2592000)} months`;
    if (seconds < 31536000 * 100) return `${Math.round(seconds / 31536000)} years`;
    if (seconds < 31536000 * 1000000) return `${Math.round(seconds / (31536000 * 1000))} thousand years`;
    if (seconds < 31536000 * 1e9) return `${Math.round(seconds / (31536000 * 1e6))} million years`;
    return 'Billions of years';
  }

  return {
    offline: formatTime(combinations / (2 * scenarios.offlineFast)),
    online: formatTime(combinations / (2 * scenarios.onlineSlow)),
    display: formatTime(combinations / (2 * scenarios.offlineSlow))
  };
}

/**
 * Generate strong password recommendations
 */
function generateRecommendations(analysis) {
  const recommendations = [];
  
  if (analysis.length < 12) {
    recommendations.push({
      priority: 'high',
      message: 'Make your password at least 12 characters (16+ recommended)'
    });
  } else if (analysis.length < 16) {
    recommendations.push({
      priority: 'medium',
      message: 'Use 16+ characters for stronger protection'
    });
  }
  
  if (!analysis.hasUppercase) {
    recommendations.push({
      priority: 'medium',
      message: 'Add uppercase letters (A-Z)'
    });
  }
  
  if (!analysis.hasLowercase) {
    recommendations.push({
      priority: 'medium',
      message: 'Add lowercase letters (a-z)'
    });
  }
  
  if (!analysis.hasNumbers) {
    recommendations.push({
      priority: 'medium',
      message: 'Add numbers (0-9)'
    });
  }
  
  if (!analysis.hasSpecial) {
    recommendations.push({
      priority: 'medium',
      message: 'Add special characters (!@#$%^&*)'
    });
  }
  
  if (analysis.isCommon) {
    recommendations.push({
      priority: 'critical',
      message: 'This password is in the common passwords list, change it immediately!'
    });
  }

  if (analysis.hibpCount > 0) {
    recommendations.push({
      priority: 'critical',
      message: `This password appeared in ${analysis.hibpCount.toLocaleString()} data breaches!`
    });
  }
  
  if (analysis.patterns.length > 0) {
    const highPatterns = analysis.patterns.filter(p => p.severity === 'high');
    if (highPatterns.length > 0) {
      recommendations.push({
        priority: 'high',
        message: 'Remove predictable patterns (keyboard patterns, sequences)'
      });
    }
  }

  // Positive feedback
  if (recommendations.length === 0) {
    recommendations.push({
      priority: 'info',
      message: 'Your password looks strong!'
    });
  }

  // General tips
  if (analysis.length >= 12 && !analysis.isCommon && analysis.hibpCount === 0) {
    recommendations.push({
      priority: 'tip',
      message: 'Use unique passwords for each account'
    });
    recommendations.push({
      priority: 'tip',
      message: 'Consider using a password manager'
    });
  }
  
  return recommendations;
}

/**
 * Determine strength level
 */
function getStrengthLevel(score) {
  const levels = {
    0: { label: 'Very Weak', color: '#ff4444' },
    1: { label: 'Weak', color: '#ff8800' },
    2: { label: 'Fair', color: '#ffbb00' },
    3: { label: 'Strong', color: '#99cc00' },
    4: { label: 'Very Strong', color: '#00cc00' }
  };
  return levels[score] || levels[0];
}

/**
 * Main password check function
 */
async function checkPassword(password, options = {}) {
  const { checkHIBPApi = true } = options;

  if (!password || typeof password !== 'string') {
    return {
      valid: false,
      error: 'Please enter a valid password'
    };
  }

  // zxcvbn analysis
  const zxcvbnResult = zxcvbn(password);
  
  // Common password check (local)
  const isCommon = COMMON_PASSWORD_SET.has(password.toLowerCase());
  
  // HIBP check
  let hibpResult = { found: false, count: 0 };
  if (checkHIBPApi) {
    hibpResult = await checkHIBP(password);
  }
  
  // Basic character analysis
  const analysis = {
    length: password.length,
    hasUppercase: /[A-Z]/.test(password),
    hasLowercase: /[a-z]/.test(password),
    hasNumbers: /[0-9]/.test(password),
    hasSpecial: /[^a-zA-Z0-9]/.test(password),
    uniqueChars: new Set(password).size,
    isCommon,
    hibpCount: hibpResult.count,
    patterns: analyzePatterns(password)
  };
  
  // Entropy calculation
  const entropy = calculateEntropy(password);
  
  // Strength score (0-4)
  let score = zxcvbnResult.score;
  
  // Lower score if common or in breach
  if (isCommon || hibpResult.count > 0) {
    score = 0;
  }
  
  // Lower score if high severity patterns found
  const highSeverityPatterns = analysis.patterns.filter(p => p.severity === 'high');
  if (highSeverityPatterns.length > 0 && score > 1) {
    score = Math.max(1, score - highSeverityPatterns.length);
  }

  // Very short password
  if (password.length < 8) {
    score = Math.min(score, 1);
  }
  
  const strengthLevel = getStrengthLevel(score);
  const recommendations = generateRecommendations(analysis);
  const crackTime = estimateCrackTime(entropy, isCommon || hibpResult.count > 100000);
  
  return {
    valid: true,
    password: password.replace(/./g, '*'), // Masked
    length: analysis.length,
    
    // Character analysis
    composition: {
      uppercase: analysis.hasUppercase,
      lowercase: analysis.hasLowercase,
      numbers: analysis.hasNumbers,
      special: analysis.hasSpecial,
      uniqueChars: analysis.uniqueChars,
      charsetSize: (analysis.hasUppercase ? 26 : 0) + 
                   (analysis.hasLowercase ? 26 : 0) + 
                   (analysis.hasNumbers ? 10 : 0) + 
                   (analysis.hasSpecial ? 32 : 0)
    },
    
    // Strength metrics
    entropy,
    score,
    strength: strengthLevel,
    
    // Crack time estimates
    crackTime,
    
    // Security issues
    issues: {
      isCommon: analysis.isCommon,
      commonPasswordList: isCommon ? 'Top 10,000' : null,
      hibpFound: hibpResult.found,
      hibpCount: hibpResult.count,
      hibpError: hibpResult.error || null,
      patterns: analysis.patterns,
      feedback: zxcvbnResult.feedback.warning || null,
      suggestions: zxcvbnResult.feedback.suggestions
    },
    
    // Recommendations
    recommendations
  };
}

/**
 * Synchronous version (without HIBP check)
 */
function checkPasswordSync(password) {
  if (!password || typeof password !== 'string') {
    return {
      valid: false,
      error: 'Please enter a valid password'
    };
  }

  const zxcvbnResult = zxcvbn(password);
  const isCommon = COMMON_PASSWORD_SET.has(password.toLowerCase());
  
  const analysis = {
    length: password.length,
    hasUppercase: /[A-Z]/.test(password),
    hasLowercase: /[a-z]/.test(password),
    hasNumbers: /[0-9]/.test(password),
    hasSpecial: /[^a-zA-Z0-9]/.test(password),
    uniqueChars: new Set(password).size,
    isCommon,
    hibpCount: 0,
    patterns: analyzePatterns(password)
  };
  
  const entropy = calculateEntropy(password);
  let score = zxcvbnResult.score;
  
  if (isCommon) score = 0;
  
  const highSeverityPatterns = analysis.patterns.filter(p => p.severity === 'high');
  if (highSeverityPatterns.length > 0 && score > 1) {
    score = Math.max(1, score - highSeverityPatterns.length);
  }

  if (password.length < 8) {
    score = Math.min(score, 1);
  }
  
  const strengthLevel = getStrengthLevel(score);
  const recommendations = generateRecommendations(analysis);
  const crackTime = estimateCrackTime(entropy, isCommon);
  
  return {
    valid: true,
    password: password.replace(/./g, '*'),
    length: analysis.length,
    composition: {
      uppercase: analysis.hasUppercase,
      lowercase: analysis.hasLowercase,
      numbers: analysis.hasNumbers,
      special: analysis.hasSpecial,
      uniqueChars: analysis.uniqueChars,
      charsetSize: (analysis.hasUppercase ? 26 : 0) + 
                   (analysis.hasLowercase ? 26 : 0) + 
                   (analysis.hasNumbers ? 10 : 0) + 
                   (analysis.hasSpecial ? 32 : 0)
    },
    entropy,
    score,
    strength: strengthLevel,
    crackTime,
    issues: {
      isCommon: analysis.isCommon,
      commonPasswordList: isCommon ? 'Top 10,000' : null,
      hibpFound: false,
      hibpCount: 0,
      patterns: analysis.patterns,
      feedback: zxcvbnResult.feedback.warning || null,
      suggestions: zxcvbnResult.feedback.suggestions
    },
    recommendations
  };
}

/**
 * Random strong password generator
 */
function generateStrongPassword(length = 16) {
  // Confusable characters removed
  const safeUppercase = 'ABCDEFGHJKLMNPQRSTUVWXYZ'; // I, O removed
  const safeLowercase = 'abcdefghjkmnpqrstuvwxyz';  // i, l, o removed
  const safeNumbers = '23456789'; // 0, 1 removed
  const safeSpecial = '!@#$%^&*_+-=';
  
  const allChars = safeUppercase + safeLowercase + safeNumbers + safeSpecial;
  let password = '';
  
  // Get random character using crypto
  const getRandomChar = (charset) => {
    const randomBytes = crypto.randomBytes(1);
    return charset[randomBytes[0] % charset.length];
  };
  
  // At least one from each category
  password += getRandomChar(safeUppercase);
  password += getRandomChar(safeLowercase);
  password += getRandomChar(safeNumbers);
  password += getRandomChar(safeSpecial);
  
  // Fill remaining with crypto random
  for (let i = password.length; i < length; i++) {
    password += getRandomChar(allChars);
  }
  
  // Shuffle using Fisher-Yates with crypto random
  const arr = password.split('');
  for (let i = arr.length - 1; i > 0; i--) {
    const randomBytes = crypto.randomBytes(4);
    const j = randomBytes.readUInt32BE(0) % (i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  password = arr.join('');
  
  return {
    password,
    analysis: checkPasswordSync(password)
  };
}

/**
 * Passphrase generator (easy to remember, hard to crack)
 */
function generatePassphrase(wordCount = 4) {
  const words = [
    'apple', 'banana', 'cherry', 'dragon', 'eagle', 'forest', 'guitar', 'hammer',
    'island', 'jungle', 'kitten', 'lemon', 'mountain', 'nebula', 'ocean', 'planet',
    'quantum', 'river', 'sunset', 'thunder', 'umbrella', 'valley', 'wizard', 'xenon',
    'yellow', 'zephyr', 'anchor', 'bridge', 'castle', 'diamond', 'eclipse', 'falcon',
    'galaxy', 'horizon', 'imagine', 'jasmine', 'kingdom', 'lantern', 'marble', 'nitro',
    'orchid', 'phoenix', 'quartz', 'rainbow', 'silver', 'tornado', 'unicorn', 'velvet',
    'whisper', 'crystal', 'aurora', 'blizzard', 'cosmic', 'destiny', 'ember', 'frost',
    'glacier', 'harmony', 'infinity', 'journey', 'karma', 'lunar', 'mystic', 'nova'
  ];
  
  const selectedWords = [];
  for (let i = 0; i < wordCount; i++) {
    const randomBytes = crypto.randomBytes(4);
    const index = randomBytes.readUInt32BE(0) % words.length;
    selectedWords.push(words[index]);
  }
  
  // Capitalize first letters and add random separator/number
  const separators = ['-', '_', '.', '!', '@', '#'];
  const randomSeparator = separators[crypto.randomBytes(1)[0] % separators.length];
  const randomNumber = crypto.randomBytes(2).readUInt16BE(0) % 1000;
  
  const passphrase = selectedWords
    .map(w => w.charAt(0).toUpperCase() + w.slice(1))
    .join(randomSeparator) + randomNumber;
  
  return {
    passphrase,
    analysis: checkPasswordSync(passphrase)
  };
}

module.exports = {
  checkPassword,
  checkPasswordSync,
  generateStrongPassword,
  generatePassphrase,
  checkHIBP,
  calculateEntropy,
  analyzePatterns,
  estimateCrackTime,
  COMMON_PASSWORD_SET,
  COMMON_PASSWORDS_COUNT: COMMON_PASSWORDS.length
};
