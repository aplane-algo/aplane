package main

// Folks Finance lending pools on each network, copied from Folks' SDK
// (@folks-finance/algorand-sdk 0.3.0: src/lend/constants). A pool lends one
// asset and mints its fAsset to depositors; the pool manager app keeps the
// pools' shared state.

type poolSpec struct {
	key      string
	appID    uint64
	assetID  uint64
	fAssetID uint64
}

type network struct {
	poolManagerAppID uint64
	pools            []poolSpec
}

var networks = map[string]network{
	"testnet": {
		poolManagerAppID: 147157634,
		pools: []poolSpec{
			{key: "ALGO", appID: 147169673, assetID: 0, fAssetID: 147171698},
			{key: "gALGO", appID: 168152517, assetID: 167184545, fAssetID: 168153084},
			{key: "xALGO", appID: 730786369, assetID: 730430700, fAssetID: 730786397},
			{key: "USDC", appID: 147170678, assetID: 67395862, fAssetID: 147171826},
			{key: "USDt", appID: 147171033, assetID: 67396430, fAssetID: 147172417},
			{key: "goBTC", appID: 147171314, assetID: 67396528, fAssetID: 147172646},
			{key: "goETH", appID: 147171345, assetID: 76598897, fAssetID: 147172881},
			{key: "ISOLATED_ALGO", appID: 744836323, assetID: 0, fAssetID: 744836632},
			{key: "ISOLATED_USDC", appID: 744836375, assetID: 67395862, fAssetID: 744836668},
			{key: "ISOLATED_TINY", appID: 744836793, assetID: 258703304, fAssetID: 744836820},
		},
	},
	"mainnet": {
		poolManagerAppID: 971350278,
		pools: []poolSpec{
			{key: "ALGO", appID: 971368268, assetID: 0, fAssetID: 971381860},
			{key: "gALGO", appID: 971370097, assetID: 793124631, fAssetID: 971383839},
			{key: "xALGO", appID: 2611131944, assetID: 1134696561, fAssetID: 2611138444},
			{key: "tALGO", appID: 3073474613, assetID: 2537013734, fAssetID: 3073480070},
			{key: "USDC", appID: 971372237, assetID: 31566704, fAssetID: 971384592},
			{key: "USDt", appID: 971372700, assetID: 312769, fAssetID: 971385312},
			{key: "GARD", appID: 1060585819, assetID: 684649988, fAssetID: 1060587336},
			{key: "EURS", appID: 1247053569, assetID: 227855942, fAssetID: 1247054501},
			{key: "WBTC_NTT", appID: 3514794123, assetID: 3495558025, fAssetID: 3514808410},
			{key: "WETH_NTT", appID: 3514795114, assetID: 3495722210, fAssetID: 3514808788},
			{key: "goBTC", appID: 971373361, assetID: 386192725, fAssetID: 971386173},
			{key: "goETH", appID: 971373611, assetID: 386195940, fAssetID: 971387073},
			{key: "WBTC", appID: 1067289273, assetID: 1058926737, fAssetID: 1067295154},
			{key: "WETH", appID: 1067289481, assetID: 887406851, fAssetID: 1067295558},
			{key: "WAVAX", appID: 1166977433, assetID: 893309613, fAssetID: 1166979636},
			{key: "WSOL", appID: 1166980669, assetID: 887648583, fAssetID: 1166980820},
			{key: "WLINK", appID: 1216434571, assetID: 1200094857, fAssetID: 1216437148},
			{key: "GOLD", appID: 1258515734, assetID: 246516580, fAssetID: 1258524377},
			{key: "SILVER", appID: 1258524099, assetID: 246519683, fAssetID: 1258524381},
			{key: "OPUL", appID: 1044267181, assetID: 287867876, fAssetID: 1044269355},
			{key: "WMPL", appID: 1166982094, assetID: 1163259470, fAssetID: 1166982296},
			{key: "ISOLATED_ALGO", appID: 3184317016, assetID: 0, fAssetID: 3184331013},
			{key: "ISOLATED_USDC", appID: 3184324594, assetID: 31566704, fAssetID: 3184331239},
			{key: "ISOLATED_TINY", appID: 3184325123, assetID: 2200000000, fAssetID: 3184331789},
			{key: "ISOLATED_FOLKS", appID: 3343137163, assetID: 3203964481, fAssetID: 3343139268},
		},
	},
}
